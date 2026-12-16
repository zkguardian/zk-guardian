// chain_recovery.cpp - One recovery, any number of chains.
#include "zkg/bip39.hpp"
#include "zkg/chains.hpp"

#include <exception>

namespace zkg::chain {

std::vector<std::string> addresses_for(std::span<const std::uint8_t> entropy32,
                                       std::span<IChainAdapter* const> adapters, std::uint32_t index) {
    const SecureBytes seed = bip39::entropy_to_seed(entropy32);
    std::vector<std::string> out;
    for (IChainAdapter* a : adapters) {
        DerivedAccount acct = a->derive(seed.view(), index);
        acct.secret_key.wipe();
        out.push_back(acct.address);
    }
    return out;
}

MultiRecoveryOutcome recover_and_sign_multichain(std::span<const wallet::CollectedShard> shards,
                                                 const Bytes32& requester_kx_public_key,
                                                 const SecureBytes& requester_kx_secret_key,
                                                 const wallet::RecoveryParams& params,
                                                 std::span<const ChainJob> jobs) {
    MultiRecoveryOutcome outcome;
    outcome.results.resize(jobs.size());

    // 0. Network guards first: refuse before any secret exists in memory.
    for (std::size_t i = 0; i < jobs.size(); ++i) {
        if (jobs[i].adapter == nullptr) throw ChainError("null chain adapter");
        outcome.results[i].chain = jobs[i].adapter->chain();
        outcome.results[i].network = jobs[i].adapter->network();  // throws on mainnet
    }

    // 1. Reconstruct the chain-agnostic secret (32 bytes of BIP-39 entropy).
    SecureBytes entropy = wallet::recover_master_secret(shards, requester_kx_public_key, requester_kx_secret_key,
                                                        params, &outcome.shards_used);
    // 2. Standard BIP-39 seed, the same one any BIP-39 wallet would compute.
    SecureBytes seed = bip39::entropy_to_seed(entropy.view());
    entropy.wipe();

    // 3. Derive every chain's key, then drop the seed.
    std::vector<DerivedAccount> accounts;
    accounts.reserve(jobs.size());
    for (std::size_t i = 0; i < jobs.size(); ++i) {
        try {
            accounts.push_back(jobs[i].adapter->derive(seed.view(), jobs[i].index));
            outcome.results[i].from = accounts.back().address;
        } catch (const std::exception& e) {
            accounts.emplace_back();
            outcome.results[i].error = e.what();
        }
    }
    seed.wipe();
    outcome.secret_zeroized = entropy.is_all_zero() && seed.is_all_zero();

    // 4. Sign each transfer, wiping each key as soon as it has signed.
    std::vector<std::optional<SignedTx>> signed_txs(jobs.size());
    for (std::size_t i = 0; i < jobs.size(); ++i) {
        if (outcome.results[i].error.empty()) {
            try {
                signed_txs[i] = jobs[i].adapter->sign_transfer(accounts[i], jobs[i].transfer);
                outcome.results[i].fee = signed_txs[i]->fee;
            } catch (const std::exception& e) {
                outcome.results[i].error = e.what();
            }
        }
        accounts[i].secret_key.wipe();
    }
    bool keys_zero = true;
    for (const auto& a : accounts) keys_zero = keys_zero && a.secret_key.is_all_zero();
    outcome.keys_zeroized = keys_zero;

    // 5. Broadcast only after every secret is gone from memory.
    for (std::size_t i = 0; i < jobs.size(); ++i) {
        if (!signed_txs[i]) continue;
        try {
            outcome.results[i].txid = jobs[i].adapter->broadcast(*signed_txs[i]);
        } catch (const std::exception& e) {
            outcome.results[i].error = e.what();
        }
    }
    return outcome;
}

}  // namespace zkg::chain
