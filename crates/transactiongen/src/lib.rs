// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfx_bytes as bytes;
use cfxkey as keylib;
use log::{debug, info, trace};

use crate::bytes::Bytes;
use cfx_types::{
    address_util::AddressUtil, cal_contract_address, Address, AddressSpaceUtil,
    BigEndianHash, CreateContractAddressType, H256, H512, U256, U512,
};
use cfxcore::{
    SharedConsensusGraph, SharedSynchronizationService, SharedTransactionPool,
};
use keylib::{public_to_address, Generator, KeyPair, Random, Secret};
use lazy_static::lazy_static;
use metrics::{register_meter_with_group, Meter};
use parking_lot::RwLock;
use primitives::{
    transaction::{native_transaction::NativeTransaction, Action},
    Account, SignedTransaction, Transaction,
};
use rand::{prelude::*, random_range};
use rlp::Encodable;
use rustc_hex::{FromHex, ToHex};
use secret_store::SharedSecretStore;
use std::{
    cmp::Ordering,
    collections::HashMap,
    convert::TryFrom,
    sync::Arc,
    thread,
    time::{self, Instant},
};
use time::Duration;

lazy_static! {
    static ref TX_GEN_METER: Arc<dyn Meter> =
        register_meter_with_group("system_metrics", "tx_gen");
}

enum TransGenState {
    Start,
    Stop,
}

pub struct TransactionGeneratorConfig {
    pub generate_tx: bool,
    pub period: time::Duration,
    pub account_count: usize,
}

impl TransactionGeneratorConfig {
    pub fn new(
        generate_tx: bool, period_ms: u64, account_count: usize,
    ) -> Self {
        TransactionGeneratorConfig {
            generate_tx,
            period: time::Duration::from_micros(period_ms),
            account_count,
        }
    }
}

pub struct TransactionGenerator {
    consensus: SharedConsensusGraph,
    sync: SharedSynchronizationService,
    txpool: SharedTransactionPool,
    secret_store: SharedSecretStore,
    state: RwLock<TransGenState>,
    account_start_index: RwLock<Option<usize>>,
    account_ready_lock: parking_lot::Mutex<()>,
    account_ready_condvar: parking_lot::Condvar,
    join_handle: RwLock<Option<thread::JoinHandle<()>>>,
}

pub type SharedTransactionGenerator = Arc<TransactionGenerator>;

impl TransactionGenerator {
    // FIXME: rename to start and return Result<Self>
    pub fn new(
        consensus: SharedConsensusGraph, txpool: SharedTransactionPool,
        sync: SharedSynchronizationService, secret_store: SharedSecretStore,
    ) -> Self {
        TransactionGenerator {
            consensus,
            txpool,
            sync,
            secret_store,
            state: RwLock::new(TransGenState::Start),
            account_start_index: RwLock::new(Option::None),
            account_ready_lock: parking_lot::Mutex::new(()),
            account_ready_condvar: parking_lot::Condvar::new(),
            join_handle: RwLock::new(None),
        }
    }

    pub fn stop(&self) {
        {
            let _guard = self.account_ready_lock.lock();
            *self.state.write() = TransGenState::Stop;
            self.account_ready_condvar.notify_all();
        }
        if let Some(join_handle) = self.join_handle.write().take() {
            join_handle.join().ok();
        }
    }

    pub fn set_genesis_accounts_start_index(&self, index: usize) {
        let _guard = self.account_ready_lock.lock();
        *self.account_start_index.write() = Some(index);
        self.account_ready_condvar.notify_all();
    }

    fn wait_for_genesis_account_start_index(&self) -> Option<usize> {
        let mut guard = self.account_ready_lock.lock();
        loop {
            if let Some(index) = *self.account_start_index.read() {
                return Some(index);
            }
            if matches!(*self.state.read(), TransGenState::Stop) {
                return None;
            }
            self.account_ready_condvar.wait(&mut guard);
        }
    }

    pub fn set_join_handle(&self, join_handle: thread::JoinHandle<()>) {
        self.join_handle.write().replace(join_handle);
    }

    pub fn generate_transactions_with_multiple_genesis_accounts(
        txgen: Arc<TransactionGenerator>,
        tx_config: TransactionGeneratorConfig,
        genesis_accounts: HashMap<Address, U256>,
    ) {
        let Some(account_start_index) =
            txgen.wait_for_genesis_account_start_index()
        else {
            return;
        };
        let mut nonce_map: HashMap<Address, U256> = HashMap::new();
        let mut balance_map: HashMap<Address, U256> = HashMap::new();
        let mut address_secret_pair: HashMap<Address, Secret> = HashMap::new();
        let mut addresses: Vec<Address> = Vec::new();

        debug!("Tx Generation Config {:?}", tx_config.generate_tx);

        let mut tx_n = 0;
        // Wait for initial tx
        loop {
            if let TransGenState::Stop = *txgen.state.read() {
                return;
            }

            // Do not generate tx in catch_up_mode
            if txgen.sync.catch_up_mode() {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            break;
        }

        debug!("Setup Usable Genesis Accounts");
        for i in 0..tx_config.account_count {
            let key_pair =
                txgen.secret_store.get_keypair(account_start_index + i);
            let address = key_pair.address();
            let secret = key_pair.secret().clone();
            addresses.push(address);
            nonce_map.insert(address, 0.into());

            let balance = genesis_accounts.get(&address).cloned();

            balance_map.insert(address, balance.unwrap_or(U256::zero()));
            address_secret_pair.insert(address, secret);
        }

        info!("Start Generating Workload");
        let start_time = Instant::now();
        // Generate more tx

        let account_count = address_secret_pair.len();
        loop {
            if let TransGenState::Stop = *txgen.state.read() {
                return;
            }

            // Randomly select sender and receiver.
            // Sender and receiver must exist in the account list.
            let mut receiver_index: usize = random_range(0..usize::MAX);
            receiver_index %= account_count;
            let receiver_address = addresses[receiver_index];

            let mut sender_index: usize = random_range(0..usize::MAX);
            sender_index %= account_count;
            let sender_address = addresses[sender_index];

            // Always send value 0
            let balance_to_transfer = U256::from(0);

            // Generate nonce for the transaction
            let sender_nonce = nonce_map.get_mut(&sender_address).unwrap();

            // FIXME: It's better first define what kind of Result type
            // FIXME: to use for this function, then change unwrap() to ?.
            let (nonce, balance) = txgen
                .txpool
                .get_state_account_info(&sender_address.with_native_space())
                .unwrap();
            if nonce.cmp(sender_nonce) != Ordering::Equal {
                *sender_nonce = nonce;
                balance_map.insert(sender_address, balance);
            }
            trace!(
                "receiver={:?} value={:?} nonce={:?}",
                receiver_address,
                balance_to_transfer,
                sender_nonce
            );
            // Generate the transaction, sign it, and push into the transaction
            // pool
            let tx: Transaction = NativeTransaction {
                nonce: *sender_nonce,
                gas_price: U256::from(1u64),
                gas: U256::from(21000u64),
                value: balance_to_transfer,
                action: Action::Call(receiver_address),
                storage_limit: 0,
                chain_id: txgen.consensus.best_chain_id().in_native_space(),
                epoch_height: txgen.consensus.best_epoch_number(),
                data: Bytes::new(),
            }
            .into();

            let signed_tx = tx.sign(&address_secret_pair[&sender_address]);
            let tx_to_insert = vec![signed_tx.transaction];
            let (txs, fail) =
                txgen.txpool.insert_new_transactions(tx_to_insert);
            if fail.is_empty() {
                txgen.sync.append_received_transactions(txs);
                //tx successfully inserted into
                // tx pool, so we can update our state about
                // nonce and balance
                {
                    let sender_balance =
                        balance_map.get_mut(&sender_address).unwrap();
                    *sender_balance -= balance_to_transfer + 21000;
                    if *sender_balance < 42000.into() {
                        addresses.remove(sender_index);
                        if addresses.is_empty() {
                            break;
                        }
                    }
                }
                *sender_nonce += U256::one();
                *balance_map.entry(receiver_address).or_insert(0.into()) +=
                    balance_to_transfer;
                tx_n += 1;
                TX_GEN_METER.mark(1);
            } else {
                // The transaction pool is full and the tx is discarded, so the
                // state should not updated. We add unconditional
                // sleep to avoid busy spin if the tx pool cannot support the
                // expected throughput.
                thread::sleep(tx_config.period);
            }

            let now = Instant::now();
            let time_elapsed = now.duration_since(start_time);
            if let Some(time_left) =
                (tx_config.period * tx_n).checked_sub(time_elapsed)
            {
                thread::sleep(time_left);
            } else {
                debug!(
                    "Elapsed time larger than the time needed for sleep: \
                     time_elapsed={:?} tx_n={}",
                    time_elapsed, tx_n
                );
            }
        }
    }
}

enum DirectTxGenIndexOp {
    Push,
    SwapRemove(usize, Address),
}

pub struct DirectTxGenRollback {
    saved_accounts: HashMap<Address, Option<(KeyPair, Account, U256)>>,
    index_ops: Vec<DirectTxGenIndexOp>,
}

impl DirectTxGenRollback {
    fn new() -> Self {
        Self {
            saved_accounts: HashMap::new(),
            index_ops: Vec::new(),
        }
    }

    fn save_account(
        &mut self, address: Address,
        accounts: &HashMap<Address, (KeyPair, Account, U256)>,
    ) {
        self.saved_accounts
            .entry(address)
            .or_insert_with(|| accounts.get(&address).cloned());
    }
}

/// This tx generator directly push simple transactions and erc20 transactions
/// into blocks. It's used in Ethereum e2d replay test.
pub struct DirectTransactionGenerator {
    // Key, simple tx, erc20 balance, array index.
    accounts: HashMap<Address, (KeyPair, Account, U256)>,
    address_by_index: Vec<Address>,
    erc20_address: Address,
}

#[allow(deprecated)]
impl DirectTransactionGenerator {
    const MAX_TOTAL_ACCOUNTS: usize = 100_000;

    pub fn new(
        start_key_pair: KeyPair, contract_creator: &Address,
        start_balance: U256, start_erc20_balance: U256,
    ) -> DirectTransactionGenerator {
        let start_address = public_to_address(start_key_pair.public(), true);
        let info = (
            start_key_pair,
            Account::new_empty_with_balance(
                &start_address.with_native_space(),
                &start_balance,
                &0.into(), /* nonce */
            ),
            start_erc20_balance,
        );
        let mut accounts = HashMap::<Address, (KeyPair, Account, U256)>::new();
        accounts.insert(start_address, info);
        let address_by_index = vec![start_address];

        let mut erc20_address = cal_contract_address(
            CreateContractAddressType::FromSenderNonceAndCodeHash,
            // A fake block_number. There field is unnecessary in Ethereum
            // replay test.
            contract_creator,
            &0.into(),
            // A fake code. There field is unnecessary in Ethereum replay test.
            &[],
        )
        .0;
        erc20_address.set_contract_type_bits();

        debug!(
            "Special Transaction Generator: erc20 contract address: {:?}",
            erc20_address
        );

        DirectTransactionGenerator {
            accounts,
            address_by_index,
            erc20_address,
        }
    }

    pub fn generate_transactions(
        &mut self, block_size_limit: &mut usize, num_txs_simple: usize,
        num_txs_erc20: usize, chain_id: u32,
    ) -> Vec<Arc<SignedTransaction>> {
        self.generate_transactions_staged(
            block_size_limit,
            num_txs_simple,
            num_txs_erc20,
            chain_id,
        )
        .0
    }

    pub fn generate_transactions_staged(
        &mut self, block_size_limit: &mut usize, mut num_txs_simple: usize,
        mut num_txs_erc20: usize, chain_id: u32,
    ) -> (Vec<Arc<SignedTransaction>>, DirectTxGenRollback) {
        let mut result = vec![];
        let mut rollback = DirectTxGenRollback::new();
        // Generate new address with 10% probability
        while num_txs_simple > 0 {
            let number_of_accounts = self.address_by_index.len();

            let sender_index: usize = random_range(0..number_of_accounts);
            let sender_address =
                *self.address_by_index.get(sender_index).unwrap();
            let sender_kp;
            let sender_balance;
            let sender_nonce;
            {
                let sender_info = self.accounts.get(&sender_address).unwrap();
                sender_kp = sender_info.0.clone();
                sender_balance = sender_info.1.balance;
                sender_nonce = sender_info.1.nonce;
            }

            let gas = U256::from(100_000u64);
            let gas_price = U256::from(1u64);
            let transaction_fee = U256::from(100_000u64);

            if sender_balance <= transaction_fee {
                rollback.save_account(sender_address, &self.accounts);
                rollback
                    .index_ops
                    .push(DirectTxGenIndexOp::SwapRemove(
                        sender_index,
                        sender_address,
                    ));
                self.accounts.remove(&sender_address);
                self.address_by_index.swap_remove(sender_index);
                continue;
            }

            let balance_to_transfer = U256::try_from(
                H512::random().into_uint() % U512::from(sender_balance),
            )
            .unwrap();

            let is_send_to_new_address = (number_of_accounts
                <= Self::MAX_TOTAL_ACCOUNTS)
                && ((number_of_accounts < 10)
                    || (rand::thread_rng().random_range(0..10) == 0));

            let receiver_address = match is_send_to_new_address {
                false => {
                    let index: usize = random_range(0..number_of_accounts);
                    *self.address_by_index.get(index).unwrap()
                }
                true => loop {
                    let kp =
                        Random.generate().expect("Fail to generate KeyPair.");
                    let address = public_to_address(kp.public(), true);
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        self.accounts.entry(address)
                    {
                        rollback
                            .saved_accounts
                            .entry(address)
                            .or_insert(None);
                        rollback.index_ops.push(DirectTxGenIndexOp::Push);
                        e.insert((
                            kp,
                            Account::new_empty_with_balance(
                                &address.with_native_space(),
                                &0.into(), /* balance */
                                &0.into(), /* nonce */
                            ),
                            0.into(),
                        ));
                        self.address_by_index.push(address);

                        break address;
                    }
                },
            };

            let tx: Transaction = NativeTransaction {
                nonce: sender_nonce,
                gas_price,
                gas,
                value: balance_to_transfer,
                action: Action::Call(receiver_address),
                storage_limit: 0,
                // FIXME: We will have to setup TRANSACTION_EPOCH_BOUND to a
                // large value to avoid FIXME: this sloppy zero
                // becomes an issue in the experiments.
                epoch_height: 0,
                chain_id,
                data: vec![0u8; 128],
            }
            .into();
            let signed_transaction = tx.sign(sender_kp.secret());
            let rlp_size = signed_transaction.transaction.rlp_bytes().len();
            if *block_size_limit <= rlp_size {
                break;
            }
            *block_size_limit -= rlp_size;

            rollback.save_account(sender_address, &self.accounts);
            rollback.save_account(receiver_address, &self.accounts);
            self.accounts.get_mut(&sender_address).unwrap().1.balance -=
                balance_to_transfer;
            self.accounts.get_mut(&sender_address).unwrap().1.nonce += 1.into();
            self.accounts.get_mut(&receiver_address).unwrap().1.balance +=
                balance_to_transfer;

            result.push(Arc::new(signed_transaction));

            num_txs_simple -= 1;
        }

        while num_txs_erc20 > 0 {
            let number_of_accounts = self.address_by_index.len();

            let sender_index: usize = random_range(0..number_of_accounts);
            let sender_address =
                *self.address_by_index.get(sender_index).unwrap();
            let sender_kp;
            let sender_balance;
            let sender_erc20_balance;
            let sender_nonce;
            {
                let sender_info = self.accounts.get(&sender_address).unwrap();
                sender_kp = sender_info.0.clone();
                sender_balance = sender_info.1.balance;
                sender_erc20_balance = sender_info.2;
                sender_nonce = sender_info.1.nonce;
            }

            let gas = U256::from(100_000u64);
            let gas_price = U256::from(1u64);
            let transaction_fee = U256::from(100_000u64);

            if sender_balance <= transaction_fee {
                rollback.save_account(sender_address, &self.accounts);
                rollback
                    .index_ops
                    .push(DirectTxGenIndexOp::SwapRemove(
                        sender_index,
                        sender_address,
                    ));
                self.accounts.remove(&sender_address);
                self.address_by_index.swap_remove(sender_index);
                continue;
            }

            let balance_to_transfer = if sender_erc20_balance == 0.into() {
                continue;
            } else {
                U256::try_from(
                    H512::random().into_uint()
                        % U512::from(sender_erc20_balance),
                )
                .unwrap()
            };

            let receiver_index = random_range(0..number_of_accounts);
            let receiver_address =
                *self.address_by_index.get(receiver_index).unwrap();

            if receiver_index == sender_index {
                continue;
            }

            // Calls transfer of ERC20 contract.
            let tx_data = (String::new()
                + "a9059cbb000000000000000000000000"
                + &receiver_address.0.to_hex::<String>()[2..]
                + {
                    let h: H256 =
                        BigEndianHash::from_uint(&balance_to_transfer);
                    &h.0.to_hex::<String>()[2..]
                })
            .from_hex()
            .unwrap();

            let tx: Transaction = NativeTransaction {
                nonce: sender_nonce,
                gas_price,
                gas,
                value: 0.into(),
                action: Action::Call(self.erc20_address),
                storage_limit: 0,
                // FIXME: We will have to setup TRANSACTION_EPOCH_BOUND to a
                // large value to avoid FIXME: this sloppy zero
                // becomes an issue in the experiments.
                epoch_height: 0,
                chain_id,
                data: tx_data,
            }
            .into();
            let signed_transaction = tx.sign(sender_kp.secret());
            let rlp_size = signed_transaction.transaction.rlp_bytes().len();
            if *block_size_limit <= rlp_size {
                break;
            }
            *block_size_limit -= rlp_size;

            rollback.save_account(sender_address, &self.accounts);
            rollback.save_account(receiver_address, &self.accounts);
            self.accounts.get_mut(&sender_address).unwrap().2 -=
                balance_to_transfer;
            self.accounts.get_mut(&sender_address).unwrap().1.nonce += 1.into();
            self.accounts.get_mut(&receiver_address).unwrap().2 +=
                balance_to_transfer;

            result.push(Arc::new(signed_transaction));

            num_txs_erc20 -= 1;
        }

        (result, rollback)
    }

    pub fn rollback(&mut self, rollback: DirectTxGenRollback) {
        for op in rollback.index_ops.into_iter().rev() {
            match op {
                DirectTxGenIndexOp::Push => {
                    self.address_by_index.pop();
                }
                DirectTxGenIndexOp::SwapRemove(idx, addr) => {
                    self.address_by_index.push(addr);
                    let last = self.address_by_index.len() - 1;
                    self.address_by_index.swap(idx, last);
                }
            }
        }
        for (addr, maybe_entry) in rollback.saved_accounts {
            match maybe_entry {
                Some(entry) => {
                    self.accounts.insert(addr, entry);
                }
                None => {
                    self.accounts.remove(&addr);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_txgen_rollback_restores_accounts_and_index() {
        // Case 1: simple transfers only (deterministic, no ERC20 loop).
        let kp = Random.generate().unwrap();
        let contract_creator = Address::zero();
        let mut txgen = DirectTransactionGenerator::new(
            kp,
            &contract_creator,
            U256::from(1_000_000_000_000u64),
            U256::from(1_000_000_000_000u64),
        );
        let initial_index = txgen.address_by_index.clone();
        let initial_accounts: HashMap<Address, (U256, U256, U256)> = txgen
            .accounts
            .iter()
            .map(|(a, (_, acc, erc20))| (*a, (acc.balance, acc.nonce, *erc20)))
            .collect();

        let mut limit = 1024 * 1024;
        let (txs, rollback) =
            txgen.generate_transactions_staged(&mut limit, 8, 0, 1);
        assert_eq!(txs.len(), 8);
        txgen.rollback(rollback);

        assert_eq!(txgen.address_by_index, initial_index);
        let restored_accounts: HashMap<Address, (U256, U256, U256)> = txgen
            .accounts
            .iter()
            .map(|(a, (_, acc, erc20))| (*a, (acc.balance, acc.nonce, *erc20)))
            .collect();
        assert_eq!(restored_accounts, initial_accounts);

        // Case 2: ERC20 transfers with two funded accounts and zero simple
        // transfers so the ERC20 holder can never be drained/evicted.
        let kp2 = Random.generate().unwrap();
        let addr2 = public_to_address(kp2.public(), true);
        let acc2 = Account::new_empty_with_balance(
            &addr2.with_native_space(),
            &U256::from(1_000_000_000_000u64),
            &0.into(),
        );
        txgen.accounts.insert(addr2, (kp2, acc2, 0.into()));
        txgen.address_by_index.push(addr2);
        let erc20_initial_index = txgen.address_by_index.clone();
        let erc20_initial_accounts: HashMap<Address, (U256, U256, U256)> =
            txgen
                .accounts
                .iter()
                .map(|(a, (_, acc, erc20))| {
                    (*a, (acc.balance, acc.nonce, *erc20))
                })
                .collect();

        let mut limit = 1024 * 1024;
        let (txs, rollback) =
            txgen.generate_transactions_staged(&mut limit, 0, 2, 1);
        assert_eq!(txs.len(), 2);
        txgen.rollback(rollback);

        assert_eq!(txgen.address_by_index, erc20_initial_index);
        let erc20_restored_accounts: HashMap<Address, (U256, U256, U256)> =
            txgen
                .accounts
                .iter()
                .map(|(a, (_, acc, erc20))| {
                    (*a, (acc.balance, acc.nonce, *erc20))
                })
                .collect();
        assert_eq!(erc20_restored_accounts, erc20_initial_accounts);
    }

    #[test]
    fn wait_for_genesis_account_start_index_unblocks_on_stop() {
        let ready_lock = Arc::new(parking_lot::Mutex::new(()));
        let ready_cvar = Arc::new(parking_lot::Condvar::new());
        let state = Arc::new(RwLock::new(TransGenState::Start));
        let start_index = Arc::new(RwLock::new(None::<usize>));

        let wait_lock = ready_lock.clone();
        let wait_cvar = ready_cvar.clone();
        let wait_state = state.clone();
        let wait_idx = start_index.clone();
        let waiter = thread::spawn(move || {
            let mut guard = wait_lock.lock();
            loop {
                if let Some(index) = *wait_idx.read() {
                    return Some(index);
                }
                if matches!(*wait_state.read(), TransGenState::Stop) {
                    return None;
                }
                wait_cvar.wait(&mut guard);
            }
        });

        thread::sleep(Duration::from_millis(20));
        {
            let _guard = ready_lock.lock();
            *state.write() = TransGenState::Stop;
            ready_cvar.notify_all();
        }
        assert_eq!(waiter.join().unwrap(), None);
    }
}
