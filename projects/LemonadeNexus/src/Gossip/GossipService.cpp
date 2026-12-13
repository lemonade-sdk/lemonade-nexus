#include <LemonadeNexus/Gossip/GossipService.hpp>
#include <LemonadeNexus/Network/DnsService.hpp>
#include <LemonadeNexus/Network/VirtualNetService.hpp>
#include <LemonadeNexus/Boringtun/BoringtunService.hpp>
#include <LemonadeNexus/Security/Policy/SecurityConstants.hpp>
#include <LemonadeNexus/Security/Transport/SecurityCodec.hpp>
#include <LemonadeNexus/Tree/PermissionTreeService.hpp>
#include <LemonadeNexus/Tree/TreeTypes.hpp>

#include <spdlog/spdlog.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <optional>
#include <unordered_set>

namespace nexus::gossip {

using json = nlohmann::json;
using asio::ip::udp;
namespace chrono = std::chrono;

namespace {

std::uint64_t steady_ms() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

std::uint64_t unix_ms() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

// Canonical preimages, defined with the other delta families below.
std::string dns_delta_canonical(const DnsRecordDelta& d);
std::string dns_delta_seq_canonical(const DnsRecordDelta& d);
std::string ipam_delta_canonical(const ipam::BackboneAllocationDelta& d);
DnsRecordDelta dns_delta_from_wire(const json& j);

// Replica key for a DNS record: one entry per (type, lowercased name).
std::string dns_replica_key(const std::string& record_type, std::string fqdn) {
    std::transform(fqdn.begin(), fqdn.end(), fqdn.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return record_type + ":" + fqdn;
}

constexpr auto kBackboneAnnounceInterval = std::chrono::seconds(300);
constexpr auto kDnsSyncDigestInterval    = std::chrono::seconds(30);
constexpr auto kSyncRequestMinInterval   = std::chrono::seconds(5);
constexpr auto kDnsReplicaSaveInterval   = std::chrono::seconds(30);
constexpr auto kTombstonePruneInterval   = std::chrono::minutes(10);
// Long enough that every server sees a removal; a server offline for longer
// than this can hand back a record removed while it was away.
constexpr auto kTombstoneRetention       = std::chrono::hours(24 * 30);
// Entries sent per SyncRequest; the requester asks again next cycle.
constexpr std::size_t kSyncMaxEntriesPerRequest = 256;
constexpr std::string_view kDnsSyncStream = "dns";
constexpr std::string_view kAccountSyncStream = "account";
// Link token events: Tier 1 to Tier 1 only, never to or from Tier 2.
constexpr std::string_view kLinkSyncStream = "link";
// Replica entries per token: its mint plus the spends and refunds of each
// generation.
constexpr std::size_t kLinkReplicaMaxEntries = auth::kLinkTokenMaxTokens * 4;
// Committed tree log blocks, keyed by height under one shared origin:
// consensus fixes their order, the stream only carries it (design A7).
constexpr std::string_view kTreeSyncStream = "tree";
constexpr std::string_view kTreeSyncOrigin = "tree-log";
// One index entry per committed height. At this cap newer heights are not
// offered; the warning names it.
constexpr std::size_t kTreeReplicaMaxEntries = std::size_t{1} << 20;
// Tree entries sent per catch-up request, and their byte budget. Entries go
// out in height order, so the requester applies them as they arrive.
constexpr std::size_t kTreeSyncMaxEntriesPerRequest = 16;
constexpr std::size_t kTreeSyncMaxBytesPerRequest = 2u * 1024u * 1024u;
// A copy waits for the network, not for this: one request of 16 entries per
// 100 ms from each server that copies.
constexpr auto kTreeRequestMinInterval = std::chrono::milliseconds(100);
constexpr auto kTreePumpInterval = std::chrono::milliseconds(50);
// Asks beyond the last reported height this often while a copy runs, and for a
// while after, so the head does not trail by a digest interval.
constexpr uint64_t kTreeProbeIntervalMs = 1000;
constexpr uint64_t kTreeProbeAfterEntryMs = 60'000;
// Blocks a server may trail and still count as current.
constexpr uint64_t kTreeCurrentSlack = 2;
// Chunk data bytes: one chunk is one datagram on the backbone.
constexpr std::size_t kTreeChunkBytes = 16 * 1024;
// Largest entry accepted, and the reassembly budget across all senders.
constexpr std::size_t kTreeMaxEntryBytes = 16u * 1024u * 1024u;
constexpr std::size_t kTreeAssemblyBudget = 32u * 1024u * 1024u;
constexpr uint64_t kTreeAssemblyMaxAgeMs = 60'000;

// Strip an optional "ed25519:" prefix to the bare base64 certificate form
// used by the revocation list.
std::string normalize_pubkey(std::string_view pk) {
    return pk.starts_with("ed25519:") ? std::string(pk.substr(8)) : std::string(pk);
}

// The retained record's canonical statement (the signed content). The
// supplied record_hash is never trusted; identity is recomputed from the
// parsed fields at every boundary.
nlohmann::json retained_record_node_data(const storage::FileStorageService::RetainedDelta& rec) {
    return nlohmann::json::parse(rec.data, nullptr, false);
}

// Canonical signed preimage for an NS slot claim. The v0.9.3 preimage covers
// five fields; v0.9.4 adds "pinned" for pinned claims only. Unpinned claims
// keep the legacy preimage so they stay wire-identical to v0.9.3 (old nodes
// never see the key, new nodes parse its absence as false). A claim is
// "pinned" only when the six-field preimage verifies.
json ns_claim_sign_payload(const NsSlotClaimData& c, bool include_pinned) {
    json p;
    if (include_pinned) p["pinned"] = true;
    p["slot"]          = c.slot;
    p["server_pubkey"] = c.server_pubkey;
    p["server_ip"]     = c.server_ip;
    p["region"]        = c.region;
    p["timestamp"]     = c.timestamp;
    return p;
}

/// The record as a typed delta. The json-to-TreeNode conversion THROWS on
/// shape mismatch (missing fields, wrong types, unknown node type); the
/// conversion is contained here so no caller in the receive path can be
/// taken down by hostile node_data. nullopt means the content is not a
/// well-formed node shape and must be treated as malformed.
std::optional<tree::TreeDelta> retained_record_to_delta(
    const storage::FileStorageService::RetainedDelta& rec) {
    if (rec.operation.empty() || rec.target_node_id.empty() ||
        rec.signer_pubkey.empty() || rec.signature.empty()) {
        return std::nullopt;
    }
    const auto nd = retained_record_node_data(rec);
    if (nd.is_discarded() || !nd.is_object()) return std::nullopt;
    tree::TreeDelta td;
    try {
        td.operation      = rec.operation;
        td.target_node_id = rec.target_node_id;
        td.node_data      = nd;
        td.signer_pubkey  = rec.signer_pubkey;
        td.signature      = rec.signature;
        td.timestamp      = rec.timestamp;
    } catch (const std::exception&) {
        return std::nullopt;
    }
    return td;
}

bool retained_record_is_malformed(const storage::FileStorageService::RetainedDelta& rec) {
    return !retained_record_to_delta(rec).has_value();
}

std::optional<std::string> retained_record_hash(
    const storage::FileStorageService::RetainedDelta& rec,
    crypto::SodiumCryptoService& crypto) {
    auto td = retained_record_to_delta(rec);
    if (!td) return std::nullopt;
    const auto canonical = tree::canonical_delta_json(*td);
    const auto msg = std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(canonical.data()), canonical.size());
    return crypto::to_hex(crypto.sha256(msg));
}

bool retained_record_signature_ok(const storage::FileStorageService::RetainedDelta& rec,
                                   crypto::SodiumCryptoService& crypto) {
    if (!rec.signer_pubkey.starts_with("ed25519:")) return false;
    auto td = retained_record_to_delta(rec);
    if (!td) return false;
    const auto canonical = tree::canonical_delta_json(*td);
    const auto msg = std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(canonical.data()), canonical.size());
    const auto pk  = crypto::from_base64(rec.signer_pubkey.substr(8));
    const auto sig = crypto::from_base64(rec.signature);
    if (pk.size() != crypto::kEd25519PublicKeySize ||
        sig.size() != crypto::kEd25519SignatureSize) {
        return false;
    }
    crypto::Ed25519PublicKey pub{};
    crypto::Ed25519Signature s{};
    std::memcpy(pub.data(), pk.data(), pk.size());
    std::memcpy(s.data(), sig.data(), sig.size());
    return crypto.ed25519_verify(pub, msg, s);
}

// Strict unsigned-integer field read: nlohmann's value() THROWS type_error
// when the key exists with a different type; reject instead.
bool u64_field(const nlohmann::json& j, const char* key, std::uint64_t& out) {
    if (!j.contains(key) || !j[key].is_number_unsigned()) return false;
    out = j[key].get<std::uint64_t>();
    return true;
}

// Record identifiers are 64 lowercase hex characters. Only such identifiers
// can occupy a pool position; other names are storage but not a position
// threat.
bool is_record_identifier(std::string_view name) {
    if (name.size() != 64) return false;
    for (char c : name) {
        const bool hexdigit = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!hexdigit) return false;
    }
    return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

GossipService::GossipService(asio::io_context& io, uint16_t port,
                               storage::FileStorageService& storage,
                               crypto::SodiumCryptoService& crypto)
    : socket_{io, udp::endpoint{udp::v4(), port}}
    , gossip_timer_{io}
    , presence_timer_{io}
    , storage_{storage}
    , crypto_{crypto}
    , port_{port}
    , tree_pump_timer_{io}
{
    // Tracked #7: kernel-default buffers (~212 KiB rcv on Linux) drop
    // concurrent ~110 KiB evidence bursts wholesale, so the service owns its
    // sizing (8 MiB each). BSD kernels FAIL an oversized request instead of
    // clamping, so fall back to the packet-sized minimum (macOS default send
    // is 9 KiB). Never fatal: the granted sizes are logged.
    constexpr int kSocketBufBytes = 8 * 1024 * 1024;
    asio::error_code ec;
    socket_.set_option(asio::socket_base::send_buffer_size(kSocketBufBytes), ec);
    if (ec) socket_.set_option(asio::socket_base::send_buffer_size(2 * 65536), ec);
    socket_.set_option(asio::socket_base::receive_buffer_size(kSocketBufBytes), ec);
    if (ec) socket_.set_option(asio::socket_base::receive_buffer_size(4 * 65536), ec);
    asio::socket_base::send_buffer_size snd{};
    asio::socket_base::receive_buffer_size rcv{};
    socket_.get_option(snd, ec);
    socket_.get_option(rcv, ec);
    spdlog::info("[{}] UDP socket buffers: requested {} bytes, granted rcv {} / snd {}",
                 name(), kSocketBufBytes, rcv.value(), snd.value());
}

void GossipService::set_root_pubkey(const crypto::Ed25519PublicKey& pk) {
    root_pubkey_ = pk;
    has_root_pubkey_ = true;
}

void GossipService::set_network_id(const std::string& network_hex) {
    expected_network_id_ = network_hex;
}

// ---------------------------------------------------------------------------
// IService lifecycle
// ---------------------------------------------------------------------------

void GossipService::on_start() {
    // The server presets the identity from the boot set. Without a preset
    // (tools and tests), load or create identity/keypair.json here.
    auto envelope = identity_preset_ ? std::nullopt
                                     : storage_.read_file("identity", "keypair.json");
    if (identity_preset_) {
        spdlog::info("[{}] using the boot-set identity keypair", name());
    } else if (envelope) {
        try {
            auto j = json::parse(envelope->data);
            auto pub_bytes = crypto::from_base64(j.value("public_key", ""));
            auto priv_bytes = crypto::from_base64(j.value("private_key", ""));

            if (pub_bytes.size() == crypto::kEd25519PublicKeySize &&
                priv_bytes.size() == crypto::kEd25519PrivateKeySize) {
                std::memcpy(keypair_.public_key.data(), pub_bytes.data(),
                            crypto::kEd25519PublicKeySize);
                std::memcpy(keypair_.private_key.data(), priv_bytes.data(),
                            crypto::kEd25519PrivateKeySize);
                spdlog::info("[{}] loaded identity keypair", name());
            } else {
                spdlog::warn("[{}] stored keypair has wrong size, regenerating", name());
                keypair_ = crypto_.ed25519_keygen();
            }
        } catch (const std::exception& e) {
            spdlog::warn("[{}] failed to parse keypair: {}, regenerating", name(), e.what());
            keypair_ = crypto_.ed25519_keygen();
        }
    } else {
        keypair_ = crypto_.ed25519_keygen();
        spdlog::info("[{}] generated new Ed25519 identity", name());

        // Persist the keypair
        storage::SignedEnvelope kp_env;
        kp_env.type = "identity_keypair";
        json kp_json;
        kp_json["public_key"] = crypto::to_base64(keypair_.public_key);
        kp_json["private_key"] = crypto::to_base64(keypair_.private_key);
        kp_env.data = kp_json.dump();
        kp_env.signer_pubkey = "ed25519:" + crypto::to_base64(keypair_.public_key);
        kp_env.timestamp = static_cast<uint64_t>(
            chrono::system_clock::to_time_t(chrono::system_clock::now()));
        (void)storage_.write_file("identity", "keypair.json", kp_env);
    }

    // Load server certificate and root pubkey
    load_server_certificate();

    // The replica's local origin is this gossip identity, the same key that
    // signs our DNS deltas.
    dns_replica_ = std::make_unique<sync::OriginReplica>(crypto::to_base64(keypair_.public_key));
    account_replica_ =
        std::make_unique<sync::OriginReplica>(crypto::to_base64(keypair_.public_key));
    link_replica_ = std::make_unique<sync::OriginReplica>(crypto::to_base64(keypair_.public_key),
                                                          kLinkReplicaMaxEntries);

    // Load known peers
    load_peers();

    // Restored DNS entries are re-verified against the peer table, so this
    // follows load_peers. Runs here or in set_dns, whichever comes last.
    load_dns_replica();
    load_account_replica();
    load_link_replica();

    // Load persisted NS slot state (restarting nodes must remember the slots
    // the mesh assigned them; the sync gate stays closed until live mesh
    // evidence opens it).
    load_ns_slots();
    register_known_ns_slots();

    // Reconstruct the transfer pool index before any transfer state can move
    // (bounded; pool files are preserved on any failure). A server that holds
    // no tree keeps no pool; set_tree_role(true) builds it on Tier 1 entry.
    if (tree_role_active_.load()) reconstruct_transfer_pool();

    // Send ServerHello to all known peers on startup (before starting async loops).
    send_startup_server_hello();

    // Start async receive loop and gossip timer after initial ServerHello
    start_receive();
    start_gossip_timer();
    start_presence_timer();
}

void GossipService::send_startup_server_hello() {
    std::vector<std::string> endpoints;
    bool have_cert = false;
    {
        std::lock_guard lock(peers_mutex_);
        spdlog::info("[{}] listening on UDP port {} (pubkey: {}, peers: {})",
                      name(), port_,
                      crypto::to_base64(keypair_.public_key),
                      peers_.size());
        if (our_certificate_ && !peers_.empty()) {
            have_cert = true;
            for (const auto& p : peers_) endpoints.push_back(p.endpoint);
        }
    }
    if (have_cert) {
        json hello = *our_certificate_;
        {
            std::lock_guard lock(mesh_state_mutex_);
            if (!our_region_.empty()) {
                hello["region"] = our_region_;
            }
            if (!our_advertised_endpoint_.empty()) {
                hello["advertised_endpoint"] = our_advertised_endpoint_;
            }
        }
        auto payload_str = hello.dump();
        std::vector<uint8_t> payload_bytes(payload_str.begin(), payload_str.end());

        for (const auto& ep : endpoints) {
            auto target = parse_endpoint(ep);
            if (target) {
                send_packet(*target, GossipMsgType::ServerHello, payload_bytes);
            }
        }
        spdlog::info("[{}] sent ServerHello to {} peers", name(), endpoints.size());
    }
}

void GossipService::on_stop() {
    spdlog::info("[{}] stopping...", name());

    backbone_alive_->store(false);
    gossip_timer_.cancel();
    tree_pump_timer_.cancel();
    presence_timer_.cancel();
    save_dns_replica();
    save_account_replica();
    save_link_replica();

    asio::error_code ec;
    socket_.close(ec);
    if (ec) {
        spdlog::warn("[{}] socket close error: {}", name(), ec.message());
    }

    save_peers();
    spdlog::info("[{}] stopped", name());
}

// ---------------------------------------------------------------------------
// IGossipProvider implementation
// ---------------------------------------------------------------------------

void GossipService::do_add_peer(std::string_view endpoint, std::string_view pubkey) {
    // Never add ourselves as a peer (e.g. peer-exchange echoing our own identity).
    if (!pubkey.empty() && pubkey == crypto::to_base64(keypair_.public_key)) {
        spdlog::debug("[{}] refusing to add self as peer ({})", name(), endpoint);
        return;
    }

    std::lock_guard lock(peers_mutex_);

    // Check if peer already exists
    auto it = std::find_if(peers_.begin(), peers_.end(),
        [&](const GossipPeer& p) { return p.pubkey == pubkey; });

    if (it != peers_.end()) {
        it->endpoint = std::string(endpoint);
        it->last_seen = static_cast<uint64_t>(
            chrono::system_clock::to_time_t(chrono::system_clock::now()));
        spdlog::debug("[{}] updated peer {} at {}", name(), pubkey, endpoint);
    } else {
        // Peer exchange accepts entries from unauthenticated senders, so the
        // table has to be bounded or a stranger can grow it without limit.
        // Certified peers are the mesh and are never refused; uncertified ones
        // share a cap. Refusing an unknown entry costs nothing: a real peer
        // re-announces, and a certified one takes the branch above.
        if (peers_.size() >= kMaxTrackedPeers &&
            !peer_certificate_is_root_signed_locked(std::string(pubkey))) {
            spdlog::debug("[{}] refusing peer {} — the peer table is at its cap of {}",
                           name(), pubkey, kMaxTrackedPeers);
            return;
        }
        GossipPeer peer;
        peer.pubkey = std::string(pubkey);
        peer.endpoint = std::string(endpoint);
        peer.last_seen = static_cast<uint64_t>(
            chrono::system_clock::to_time_t(chrono::system_clock::now()));
        peer.reputation = 1.0f;
        peers_.push_back(std::move(peer));
        spdlog::info("[{}] added peer {} at {}", name(), pubkey, endpoint);
    }
}

void GossipService::do_remove_peer(std::string_view pubkey) {
    bool removed = false;
    {
        std::lock_guard lock(peers_mutex_);
        auto it = std::remove_if(peers_.begin(), peers_.end(),
            [&](const GossipPeer& p) { return p.pubkey == pubkey; });

        if (it != peers_.end()) {
            peers_.erase(it, peers_.end());
            removed = true;
            spdlog::info("[{}] removed peer {}", name(), pubkey);
        }
    }
    if (removed) {
        // Persist the ban immediately, outside the lock (save_peers takes
        // peers_mutex_ itself): a ban must survive an unclean shutdown, so it
        // cannot wait for the on_stop save.
        save_peers();
    }
}

void GossipService::do_send_digest(const GossipPeer& peer) {

    std::string generation;
    std::uint64_t latest_pos = 0;
    {
        std::lock_guard lock(transfer_mutex_);
        generation = pool_generation_;
        latest_pos = pool_latest_position_locked();
    }

    // Build digest JSON payload. The digest carries this node's transfer-pool
    // position and log generation — node-local values that never bind any
    // record.
    json digest;
    digest["latest_pos"] = latest_pos;
    digest["log_generation"] = generation;
    digest["peer_count"] = static_cast<std::uint32_t>(peer_count());
    digest["timestamp"] = static_cast<std::uint64_t>(
        chrono::system_clock::to_time_t(chrono::system_clock::now()));

    auto payload_str = digest.dump();
    std::vector<uint8_t> payload(payload_str.begin(), payload_str.end());

    if (!send_backbone_packet(peer, GossipMsgType::Digest, payload)) {
        spdlog::trace("[{}] no backbone path to {}; digest not sent", name(),
                      peer.pubkey.substr(0, 12));
        return;
    }
    spdlog::trace("[{}] sent digest to {} (pos={}, generation={})",
                   name(), peer.backbone_ip, latest_pos, generation.substr(0, 8));
}

void GossipService::do_handle_digest(const GossipPeer& peer, uint64_t their_pos,
                                       const std::string& their_generation) {
    // Identity is the authenticated packet signer (passed through as
    // peer.pubkey by the handler), not the NAT-able endpoint.
    if (peer.pubkey.empty()) return;

    uint64_t from_pos = 0;
    {
        std::lock_guard lock(transfer_mutex_);
        const auto now = steady_ms();

        // Cap the per-peer log before allocating state for a new identity.
        if (!peer_logs_.count(peer.pubkey) && peer_logs_.size() >= peer_log_cap()) {
            evict_idle_peer_logs_locked(now);
            if (peer_logs_.size() >= peer_log_cap()) {
                spdlog::debug("[{}] no transfer state for digest from {} — peer log "
                              "cap reached", name(), peer.pubkey);
                return;
            }
        }

        auto& st = peer_logs_[peer.pubkey];
        st.last_digest_ms = now;

        if (!their_generation.empty() && st.generation != their_generation) {
            // New log generation: positions from the old log mean nothing.
            // Invalidate the outstanding request and reset the cursor. The
            // stall budget and backoff persist — a new log is not a retry
            // reset.
            st.generation = their_generation;
            st.cursor = 0;
            outstanding_.erase(peer.pubkey);
        }

        if (their_generation.empty()) return;  // reports no generation: nothing to request
        if (st.backoff_until_ms > now) return; // exhausted budget: repeated digests do not reset it
        if (their_pos <= st.cursor) return;    // caught up

        from_pos = st.cursor;
    }

    spdlog::debug("[{}] digest from {} (their_pos={}, generation={})",
                   name(), peer.endpoint, their_pos, their_generation.substr(0, 8));
    maybe_request_from(peer.pubkey, from_pos);
}

// ---------------------------------------------------------------------------
// Delta record transfer: pool index, retention, admission, requests
// ---------------------------------------------------------------------------

std::uint64_t GossipService::pool_latest_position_locked() const {
    return pool_position_index_.empty()
               ? 0
               : pool_position_index_.rbegin()->first;
}

std::string GossipService::make_pool_generation_locked() {
    std::array<uint8_t, 16> buf{};
    crypto_.random_bytes(std::span<uint8_t>(buf));
    return crypto::to_hex(std::span<const uint8_t>(buf));
}

void GossipService::reconstruct_transfer_pool() {
    std::lock_guard lock(transfer_mutex_);

    // Rebuild from scratch: the index is always re-derived from the pool
    // files, never merged with a previous reconstruction. This is the only
    // path that may clear an uncertain-write quarantine — verified content
    // is re-indexed at its own position; anything else makes the pool
    // unavailable.
    pool_has_uncertain_write_ = false;
    pool_position_index_.clear();
    pool_hash_to_position_.clear();
    pool_verified_.clear();
    pool_excluded_.clear();
    pool_temp_hashes_.clear();
    pool_verified_bytes_ = 0;
    pool_excluded_bytes_ = 0;
    pool_temp_bytes_ = 0;
    pool_entry_count_ = 0;
    pool_next_position_ = 1;
    pool_available_ = false;
    pool_reconstructed_ = false;

    const auto unavailable = [this](std::string_view why) {
        pool_available_ = false;
        pool_reconstructed_ = true;
        // An unavailable pool exposes no transfer view: the index is cleared
        // (the files are preserved on disk and re-derived by a later
        // reconstruction). Nothing is served, reported, or retained.
        pool_position_index_.clear();
        pool_hash_to_position_.clear();
        pool_verified_.clear();
        pool_verified_bytes_ = 0;
        pool_excluded_.clear();
        pool_excluded_bytes_ = 0;
        pool_temp_hashes_.clear();
        pool_temp_bytes_ = 0;
        pool_entry_count_ = 0;
        pool_next_position_ = 1;
        spdlog::critical("[{}] transfer pool unavailable: {} — pool files are "
                         "preserved; transfer and new retention are refused",
                         name(), why);
    };

    const auto max_records = effective_pool_max_records();
    const auto max_bytes = effective_pool_max_bytes();

    // Enforce the bounds before reading any record content. An
    // interrupted scan is not an inventory: it must not be presented as an
    // empty or complete pool.
    const auto listing = storage_.list_pool_entries();
    if (listing.error) {
        unavailable("pool directory scan failed");
        return;
    }
    if (listing.truncated) {
        unavailable("pool directory scan truncated at the entry cap");
        return;
    }
    const auto& entries = listing.entries;
    std::uint64_t total_bytes = 0;
    for (const auto& e : entries) {
        if (e.size_bytes > max_bytes) { total_bytes = max_bytes + 1; break; }
        total_bytes += e.size_bytes;
    }
    if (entries.size() > max_records) {
        unavailable("pool entry count " + std::to_string(entries.size()) +
                    " exceeds the bound " + std::to_string(max_records));
        return;
    }
    if (total_bytes > max_bytes) {
        unavailable("pool byte total " + std::to_string(total_bytes) +
                    " exceeds the bound " + std::to_string(max_bytes));
        return;
    }
    pool_entry_count_ = entries.size();

    // Generation metadata must be consistent with the records. Unreadable
    // metadata is not absent: it must not be replaced over unreadable state.
    const bool has_record_file =
        std::any_of(entries.begin(), entries.end(),
                    [](const auto& e) { return e.record; });
    storage::FileStorageService::PoolMetaRead meta_state{};
    if (auto meta = storage_.read_pool_generation(meta_state)) {
        pool_generation_ = *meta;
    } else {
        if (meta_state == storage::FileStorageService::PoolMetaRead::IoError) {
            unavailable("generation metadata exists but cannot be read");
            return;
        }
        if (has_record_file) {
            unavailable("records exist without generation metadata");
            return;
        }
        pool_generation_ = make_pool_generation_locked();
        if (!storage_.write_pool_generation(pool_generation_)) {
            unavailable("cannot persist pool generation");
            return;
        }
    }

    // An excluded RECORD identifier means the position it occupied cannot be
    // reconstructed: the log can no longer be proven complete, and a new
    // record might be assigned that position. Unavailable, not shortened.
    bool position_unreconstructable = false;
    const auto exclude = [this, &position_unreconstructable](
        const storage::FileStorageService::PoolEntry& e) {
        pool_excluded_.insert(e.hash);
        pool_excluded_bytes_ += e.size_bytes;
        if (is_record_identifier(e.hash)) position_unreconstructable = true;
    };

    for (const auto& e : entries) {
        if (e.temporary) {
            // In-flight or orphaned temp files count as storage at runtime
            // capacity; they are never indexed.
            pool_temp_bytes_ += e.size_bytes;
            pool_temp_hashes_.insert(e.hash);
            spdlog::warn("[{}] ignoring stale pool temp file {} ({} bytes)",
                         name(), e.hash, e.size_bytes);
            continue;
        }
        if (!e.record) {
            pool_excluded_.insert(e.hash);
            pool_excluded_bytes_ += e.size_bytes;
            spdlog::warn("[{}] excluding unrecognized pool entry {} ({} bytes)",
                         name(), e.hash, e.size_bytes);
            continue;
        }

        storage::FileStorageService::PoolRead result;
        auto text = storage_.read_pool_record(e.hash, kMaxRetainedRecordBytes, result);
        if (result == storage::FileStorageService::PoolRead::Oversized) {
            exclude(e);
            spdlog::critical("[{}] pool record {} exceeds the per-record bound "
                             "({} bytes); excluded from the index, file preserved",
                             name(), e.hash, e.size_bytes);
            continue;
        }
        if (!text.has_value()) {
            if (result == storage::FileStorageService::PoolRead::IoError) {
                unavailable("pool record " + e.hash + " exists but cannot be read");
                return;
            }
            unavailable("pool record " + e.hash + " disappeared during reconstruction");
            return;
        }

        auto rec = storage::FileStorageService::RetainedDelta::from_json(*text);
        if (!rec.has_value()) {
            exclude(e);
            spdlog::critical("[{}] pool record {} is not valid retained content; "
                             "excluded from the index, file preserved", name(), e.hash);
            continue;
        }

        // Re-verify the author signature and recompute the identifier from
        // the canonical content. The stored hash field is never trusted.
        const auto computed = retained_record_hash(*rec, crypto_);
        const bool sig_ok = retained_record_signature_ok(*rec, crypto_);
        if (!computed || *computed != e.hash || !sig_ok) {
            exclude(e);
            spdlog::critical("[{}] pool record {} {} — excluded from the index, "
                             "file preserved", name(), e.hash,
                             !computed ? "content is not a well-formed statement"
                             : *computed != e.hash
                                 ? "content does not match its identifier"
                                 : "author signature does not verify");
            continue;
        }

        if (rec->position == 0 || rec->position > max_records ||
            pool_position_index_.count(rec->position)) {
            unavailable("inconsistent pool position metadata at record " + e.hash);
            return;
        }

        pool_position_index_[rec->position] = e.hash;
        pool_hash_to_position_[e.hash] = rec->position;
        pool_verified_.insert(e.hash);
        pool_verified_bytes_ += e.size_bytes;
        pool_next_position_ = std::max(pool_next_position_, rec->position + 1);
    }

    if (position_unreconstructable) {
        unavailable("an excluded record identifier cannot have its position "
                    "reconstructed; positions beyond the verified prefix cannot "
                    "be proven free");
        return;
    }

    // Completing the failed durability operation: a write whose post-rename
    // directory sync failed (or any earlier crash) leaves directory-entry
    // durability unproven. The recovered pool is published only after the
    // pool directory itself is synchronized; a restart alone is not proof
    // of durability.
    if (!storage_.sync_pool_directory()) {
        unavailable("pool directory synchronization failed");
        return;
    }

    pool_available_ = true;
    pool_reconstructed_ = true;
    spdlog::info("[{}] transfer pool reconstructed: {} verified record(s) "
                 "({} bytes), {} excluded identifier(s), latest position {}",
                 name(), pool_position_index_.size(), pool_verified_bytes_,
                 pool_excluded_.size(), pool_latest_position_locked());
}

GossipService::PoolRetain GossipService::retain_verified_record(
        const storage::FileStorageService::RetainedDelta& rec, uint64_t& out_position) {
    std::lock_guard lock(transfer_mutex_);
    if (!pool_reconstructed_) return PoolRetain::RefusedUnavailable;
    if (retained_record_is_malformed(rec)) return PoolRetain::RefusedMalformed;

    // An uncertain write quarantines the pool: the bytes may be on disk,
    // so the position must not be handed out again and the storage must not
    // be ignored. Only the startup reconstruction reconciles the state.
    if (pool_has_uncertain_write_) return PoolRetain::RefusedUnavailable;

    const auto max_records = effective_pool_max_records();
    const auto max_bytes = effective_pool_max_bytes();

    // Identity is recomputed from the content; the supplied hash is never
    // trusted.
    const auto hash = retained_record_hash(rec, crypto_);
    if (!hash) return PoolRetain::RefusedMalformed;

    if (auto it = pool_hash_to_position_.find(*hash);
        it != pool_hash_to_position_.end()) {
        out_position = it->second;
        return PoolRetain::Duplicate;
    }
    if (!pool_available_) return PoolRetain::RefusedUnavailable;
    if (pool_entry_count_ + 1 > max_records) return PoolRetain::RefusedCapacity;

    // A stored file we could not verify still occupies its identifier:
    // overwriting it would destroy evidence and could resurrect a colliding
    // record. Refuse while it exists.
    if (pool_temp_hashes_.count(*hash)) return PoolRetain::RefusedCollision;
    const auto file_state = storage_.pool_record_state(*hash);
    if (file_state == storage::FileStorageService::PoolFileState::Present) {
        return PoolRetain::RefusedCollision;
    }
    if (file_state == storage::FileStorageService::PoolFileState::IoError) {
        spdlog::error("[{}] cannot establish absence of pool record {}; retention "
                      "refused", name(), *hash);
        return PoolRetain::RefusedUnavailable;
    }

    const auto position = pool_next_position_;
    storage::FileStorageService::RetainedDelta stored = rec;
    stored.position = position;
    stored.record_hash = *hash;
    const auto text = stored.to_json();
    if (text.size() > kMaxRetainedRecordBytes) return PoolRetain::RefusedOversize;
    // Capacity accounting includes the excluded evidence bytes and the
    // temp files: corruption and in-flight writes do not create free
    // capacity.
    if (pool_verified_bytes_ + pool_excluded_bytes_ + pool_temp_bytes_ +
        text.size() > max_bytes) {
        return PoolRetain::RefusedCapacity;
    }
    if (test_fail_next_pool_write_) {
        test_fail_next_pool_write_ = false;
        return PoolRetain::FailedWrite;
    }
    const auto write_result = storage_.write_pool_record(*hash, text);
    if (write_result == storage::FileStorageService::PoolWrite::Uncertain) {
        // The rename may have left the record on disk. The position is
        // burned — never handed out again — and the pool is quarantined:
        // no further retention until the startup reconstruction verifies
        // the content (and re-indexes it) or finds it unreadable (and marks
        // the pool unavailable). Neither the position nor the bytes are
        // ignored.
        pool_next_position_ = position + 1;
        pool_has_uncertain_write_ = true;
        pool_available_ = false;
        spdlog::critical("[{}] pool write at position {} is uncertain (rename "
                         "done, directory sync failed); position burned and pool "
                         "quarantined until a restart reconciles the state",
                         name(), position);
        return PoolRetain::FailedWrite;
    }
    if (write_result != storage::FileStorageService::PoolWrite::Ok) {
        return PoolRetain::FailedWrite;
    }

    // Acceptance is published only after the durable write succeeded.
    pool_position_index_[position] = *hash;
    pool_hash_to_position_[*hash] = position;
    pool_verified_.insert(*hash);
    pool_verified_bytes_ += text.size();
    ++pool_entry_count_;
    pool_next_position_ = position + 1;
    out_position = position;
    return PoolRetain::Retained;
}

bool GossipService::retain_local_delta(
        const storage::FileStorageService::RetainedDelta& rec) {
    if (!tree_role_active_.load()) return false;
    uint64_t position = 0;
    const auto result = retain_verified_record(rec, position);
    if (result == PoolRetain::Retained) {
        spdlog::debug("[{}] retained local delta for {} on '{}' (position {})",
                      name(), rec.operation, rec.target_node_id, position);
        return true;
    }
    if (result == PoolRetain::Duplicate) return true;
    spdlog::warn("[{}] local delta retention refused for {} on '{}' (pool full, "
                 "unavailable, or write failed); the applied mutation is unaffected",
                 name(), rec.operation, rec.target_node_id);
    return false;
}

void GossipService::test_set_outstanding_deadline(std::string_view peer_pubkey,
                                                  std::uint64_t deadline_ms) {
    std::lock_guard lock(transfer_mutex_);
    auto it = outstanding_.find(std::string(peer_pubkey));
    if (it != outstanding_.end()) it->second.deadline_ms = deadline_ms;
}

bool GossipService::test_pool_has_uncertain_write() const {
    std::lock_guard lock(transfer_mutex_);
    return pool_has_uncertain_write_;
}

GossipService::Admission GossipService::admit_received_record(const nlohmann::json& r) {
    try {
    // 1. Statement fields. Transport positions are not part of the statement
    //    and never bind it.
    if (!r.is_object() ||
        !r.contains("operation") || !r["operation"].is_string() ||
        !r.contains("target_node_id") || !r["target_node_id"].is_string() ||
        !r.contains("node_data") || !r["node_data"].is_object() ||
        !r.contains("signer_pubkey") || !r["signer_pubkey"].is_string() ||
        !r.contains("signature") || !r["signature"].is_string() ||
        !r.contains("timestamp") || !r["timestamp"].is_number_unsigned()) {
        spdlog::warn("[{}] received record with malformed statement fields — "
                     "refused (final)", name());
        return Admission::RefusedFinal;
    }

    storage::FileStorageService::RetainedDelta rec;
    rec.operation      = r["operation"].get<std::string>();
    rec.target_node_id = r["target_node_id"].get<std::string>();
    rec.data           = r["node_data"].dump();
    rec.signer_pubkey  = r["signer_pubkey"].get<std::string>();
    rec.signature      = r["signature"].get<std::string>();
    rec.timestamp      = r["timestamp"].get<std::uint64_t>();

    // 2. The original author's signature over the canonical statement.
    if (!retained_record_signature_ok(rec, crypto_)) {
        spdlog::warn("[{}] received record for {} on '{}' has an invalid author "
                     "signature — refused (final)",
                     name(), rec.operation, rec.target_node_id);
        return Admission::RefusedFinal;
    }

    // 3. Existing operation-derived permissions. Only a statement no
    //    operation could ever name is final: an UNKNOWN operation is
    //    permanently invalid. A known operation that lacks the required
    //    permission in the CURRENT tree is not necessarily permanently
    //    invalid — like a missing context it is retryable, and the same
    //    signed statement is admitted once the context allows it.
    if (tree_) {
        if (tree_->required_permission_for(rec.operation) == acl::Permission::None) {
            spdlog::warn("[{}] received record for unknown operation '{}' — "
                         "refused (final)", name(), rec.operation);
            return Admission::RefusedFinal;
        }
        const auto authz = tree_->authorize_delta_statement(
            rec.operation, rec.target_node_id,
            retained_record_node_data(rec), rec.signer_pubkey);
        if (authz == tree::PermissionTreeService::DeltaAuthorization::ContextMissing) {
            spdlog::debug("[{}] received record for {} on '{}': permission context "
                          "missing — refused (retryable)",
                          name(), rec.operation, rec.target_node_id);
            return Admission::RefusedRetryable;
        }
        if (authz == tree::PermissionTreeService::DeltaAuthorization::Denied) {
            spdlog::debug("[{}] received record for {} on '{}' lacks the required "
                          "permission in the current tree — refused (retryable)",
                          name(), rec.operation, rec.target_node_id);
            return Admission::RefusedRetryable;
        }
    } else {
        // No tree wired: no permission context exists to evaluate.
        spdlog::debug("[{}] received record for {} on '{}': no permission context "
                      "— refused (retryable)", name(), rec.operation, rec.target_node_id);
        return Admission::RefusedRetryable;
    }

    // 4. Retain. Every retention refusal is retryable: capacity, collision,
    //    oversize, unavailability, and write failure are transfer
    //    conditions, not statement defects.
    uint64_t position = 0;
    const auto rr = retain_verified_record(rec, position);
    switch (rr) {
        case PoolRetain::Retained:
            spdlog::debug("[{}] retained received record for {} on '{}' (position {})",
                          name(), rec.operation, rec.target_node_id, position);
            return Admission::Accepted;
        case PoolRetain::Duplicate:
            return Admission::Duplicate;
        default:
            return Admission::RefusedRetryable;
    }
    } catch (const std::exception& e) {
        // Hostile content must not escape the admission boundary: any
        // conversion or allocation failure is a transfer stall, not a crash
        // and not a final verdict on the statement.
        spdlog::error("[{}] received record failed to process: {} — refused "
                      "(retryable)", name(), e.what());
        return Admission::RefusedRetryable;
    }
}

void GossipService::maybe_request_from(const std::string& peer_pubkey, uint64_t from_pos) {
    if (peer_pubkey.empty()) return;
    // Requests go over the backbone; without a path, no slot is taken.
    const auto peer = find_peer_by_pubkey(peer_pubkey);
    if (!peer || !backbone_path_ready(*peer)) return;

    bool will_send = false;
    std::uint64_t nonce = 0;
    {
        std::lock_guard lock(transfer_mutex_);
        const auto now = steady_ms();

        // Expired requests free their slot.
        for (auto it = outstanding_.begin(); it != outstanding_.end();) {
            if (it->second.deadline_ms < now) it = outstanding_.erase(it);
            else ++it;
        }

        if (outstanding_.count(peer_pubkey)) return;
        if (outstanding_.size() >= kOutstandingGlobal) {
            spdlog::debug("[{}] delta request to {} refused — outstanding cap ({}) "
                          "reached", name(), peer_pubkey, kOutstandingGlobal);
            return;
        }
        auto st = peer_logs_.find(peer_pubkey);
        if (st == peer_logs_.end()) return;  // a request binds to a known generation

        std::array<uint8_t, 8> nb{};
        crypto_.random_bytes(std::span<uint8_t>(nb));
        std::memcpy(&nonce, nb.data(), 8);
        if (nonce == 0) nonce = 1;
        outstanding_[peer_pubkey] = OutstandingRequest{
            nonce, from_pos, st->second.generation, now + kRequestTimeoutMs};
        will_send = true;
    }
    if (!will_send) return;

    json request;
    request["nonce"] = nonce;
    request["from_pos"] = from_pos;
    auto s = request.dump();
    std::vector<uint8_t> payload(s.begin(), s.end());
    if (!send_backbone_packet(*peer, GossipMsgType::DeltaRequest, payload)) {
        // The slot expires at its deadline like an unanswered request.
        spdlog::debug("[{}] delta request to {} not sent", name(), peer_pubkey);
        return;
    }
    spdlog::debug("[{}] delta request to {} (nonce={}, from_pos={})",
                   name(), peer_pubkey, nonce, from_pos);
}

void GossipService::evict_idle_peer_logs_locked(std::uint64_t now) {
    // Only entries with no outstanding request and no active backoff may be
    // evicted: eviction must not provide a retry bypass.
    while (peer_logs_.size() >= peer_log_cap()) {
        std::string stalest;
        std::uint64_t stalest_seen = ~std::uint64_t{0};
        for (const auto& [pk, st] : peer_logs_) {
            if (outstanding_.count(pk)) continue;
            if (st.backoff_until_ms > now) continue;
            if (st.last_digest_ms < stalest_seen) {
                stalest_seen = st.last_digest_ms;
                stalest = pk;
            }
        }
        if (stalest.empty()) break;  // nothing removable: refuse new state instead
        peer_logs_.erase(stalest);
    }
}

std::size_t GossipService::peer_count() const {
    std::lock_guard lock(peers_mutex_);
    return peers_.size();
}

std::optional<GossipPeer> GossipService::find_peer_by_pubkey(std::string_view b64) const {
    std::lock_guard lock(peers_mutex_);
    for (const auto& p : peers_) {
        if (p.pubkey == b64) return p;
    }
    return std::nullopt;
}

std::vector<GossipPeer> GossipService::do_get_peers() const {
    std::lock_guard lock(peers_mutex_);
    return peers_;
}

// ---------------------------------------------------------------------------
// UDP async receive
// ---------------------------------------------------------------------------

void GossipService::start_receive() {
    // Never arm on a closed socket: the completion would fail instantly and
    // the error path below would rearm forever. A stopped service simply
    // stops receiving; the same object is not restarted (tests and callers
    // construct a fresh service over the retained storage).
    if (!socket_.is_open()) return;
    arm_receive();
}

void GossipService::arm_receive() {
    ++test_receive_arm_count_;
    socket_.async_receive_from(
        asio::buffer(recv_buffer_), remote_endpoint_,
        [this](const asio::error_code& ec, std::size_t bytes) {
            if (!ec) {
                handle_receive(bytes);
                start_receive();
            } else if (ec != asio::error::operation_aborted &&
                       ec != asio::error::bad_descriptor &&
                       ec != asio::error::not_socket) {
                // Terminal descriptor errors must not rearm: the descriptor
                // will not recover by retrying.
                ++test_receive_error_count_;
                spdlog::error("[{}] UDP receive error: {}", name(), ec.message());
                start_receive();
            }
        });
}

void GossipService::handle_receive(std::size_t bytes_received) {
    process_datagram(recv_buffer_.data(), bytes_received, remote_endpoint_, Via::Public);
}

void GossipService::process_datagram(const uint8_t* data, std::size_t bytes_received,
                                     const asio::ip::udp::endpoint& from, Via via) {
    // Minimum packet: header + signature (no payload)
    if (bytes_received < kGossipHeaderSize) {
        spdlog::debug("[{}] packet too small ({} bytes) from {}:{}",
                       name(), bytes_received,
                       from.address().to_string(),
                       from.port());
        return;
    }

    // Parse header
    GossipPacketHeader header;
    std::memcpy(&header, data, kGossipHeaderSize);

    // Validate magic and version
    if (header.magic != kGossipMagic) {
        spdlog::debug("[{}] invalid magic 0x{:04X} from {}:{}",
                       name(), header.magic,
                       from.address().to_string(),
                       from.port());
        return;
    }

    if (header.version != kGossipVersion) {
        spdlog::debug("[{}] unsupported version {} from {}:{}",
                       name(), header.version,
                       from.address().to_string(),
                       from.port());
        return;
    }

    // Validate total packet size: header + payload + signature
    const std::size_t expected_size = kGossipHeaderSize +
                                       header.payload_length +
                                       kGossipSignatureSize;
    if (bytes_received < expected_size) {
        spdlog::debug("[{}] truncated packet ({} < {} expected) from {}:{}",
                       name(), bytes_received, expected_size,
                       from.address().to_string(),
                       from.port());
        return;
    }

    // Verify packet signature
    if (!verify_packet_signature(data, expected_size)) {
        spdlog::warn("[{}] invalid packet signature from {}:{}",
                      name(), from.address().to_string(),
                      from.port());
        return;
    }

    // Update peer last_seen
    const auto sender_pubkey_b64 = crypto::to_base64(
        std::span<const uint8_t>{header.sender_pubkey, 32});
    {
        std::lock_guard lock(peers_mutex_);
        auto it = std::find_if(peers_.begin(), peers_.end(),
            [&](const GossipPeer& p) { return p.pubkey == sender_pubkey_b64; });
        if (it != peers_.end()) {
            it->last_seen = static_cast<uint64_t>(
                chrono::system_clock::to_time_t(chrono::system_clock::now()));
        }
    }

    const auto* payload = data + kGossipHeaderSize;
    const auto payload_len = header.payload_length;

    // Replicated state that exposes members (tree records, account
    // envelopes) and catch-up sync travel only on the encrypted backbone;
    // they are refused on the public socket. Everything else keeps its
    // public path, where its existing gates were designed.
    const bool backbone_only =
        header.msg_type == GossipMsgType::Digest ||
        header.msg_type == GossipMsgType::DeltaRequest ||
        header.msg_type == GossipMsgType::DeltaResponse ||
        header.msg_type == GossipMsgType::SyncDigest ||
        header.msg_type == GossipMsgType::SyncRequest ||
        header.msg_type == GossipMsgType::AccountEnvelopeSync ||
        header.msg_type == GossipMsgType::TreeLogSync ||
        header.msg_type == GossipMsgType::LinkTokenSync ||
        header.msg_type == GossipMsgType::PresenceSync;
    if (via == Via::Public && backbone_only) {
        if (denial_log_allowed("public-backbone-only:" + sender_pubkey_b64,
                               std::chrono::steady_clock::now())) {
            spdlog::warn("[{}] DENIED type {} from {}:{} on the public socket — "
                         "accepted only on the backbone", name(),
                         gossip::gossip_msg_type_name(static_cast<uint8_t>(header.msg_type)),
                         from.address().to_string(),
                         from.port());
        }
        return;
    }
    if (via == Via::Backbone && !backbone_only &&
        header.msg_type != GossipMsgType::DnsRecordSync) {
        spdlog::debug("[{}] dropped type {} on the backbone from {}",
                      name(), gossip::gossip_msg_type_name(static_cast<uint8_t>(header.msg_type)),
                      from.address().to_string());
        return;
    }

    // Dispatch by message type
    switch (header.msg_type) {
        case GossipMsgType::Digest:
            handle_digest_message(from, payload, payload_len,
                                  sender_pubkey_b64, via);
            break;
        case GossipMsgType::DeltaRequest:
            handle_delta_request(from, payload, payload_len,
                                 sender_pubkey_b64, via);
            break;
        case GossipMsgType::DeltaResponse:
            handle_delta_response(from, sender_pubkey_b64, payload, payload_len, via);
            break;
        case GossipMsgType::AntiEntropy:
            handle_anti_entropy(from, payload, payload_len);
            break;
        case GossipMsgType::PeerExchange:
            handle_peer_exchange(from, payload, payload_len);
            break;
        case GossipMsgType::ServerHello:
            handle_server_hello(from, payload, payload_len,
                                sender_pubkey_b64);
            break;
        case GossipMsgType::AclDelta:
            handle_acl_delta(from, sender_pubkey_b64, payload, payload_len);
            break;
        case GossipMsgType::DnsRecordSync:
            handle_dns_record_sync(from, sender_pubkey_b64, payload, payload_len, via);
            break;
        case GossipMsgType::BackboneIpamSync:
            handle_backbone_ipam_sync(from, sender_pubkey_b64, payload, payload_len);
            break;
        case GossipMsgType::NsSlotClaim:
            handle_ns_slot_claim(from, payload, payload_len);
            break;
        case GossipMsgType::MisbehaviorProofBroadcast:
            handle_misbehavior_proof(from, payload, payload_len);
            break;
        case GossipMsgType::SecurityEnvelope:
            handle_security_envelope(header.sender_pubkey, payload, payload_len);
            break;
        case GossipMsgType::SyncDigest:
            handle_sync_digest(from, sender_pubkey_b64, payload, payload_len, via);
            break;
        case GossipMsgType::SyncRequest:
            handle_sync_request(from, sender_pubkey_b64, payload, payload_len, via);
            break;
        case GossipMsgType::AccountEnvelopeSync:
            handle_account_envelope_sync(from, sender_pubkey_b64, payload, payload_len, via);
            break;
        case GossipMsgType::TreeLogSync:
            handle_tree_log_sync(from, sender_pubkey_b64, payload, payload_len, via);
            break;
        case GossipMsgType::LinkTokenSync:
            handle_link_token_sync(from, sender_pubkey_b64, payload, payload_len, via);
            break;
        case GossipMsgType::PresenceSync:
            handle_presence_sync(from, sender_pubkey_b64, payload, payload_len, via);
            break;
        default:
            spdlog::warn("[{}] unknown message type 0x{:02X} from {}:{}",
                          name(), static_cast<uint8_t>(header.msg_type),
                          from.address().to_string(),
                          from.port());
            break;
    }
}

// ---------------------------------------------------------------------------
// Message handlers
// ---------------------------------------------------------------------------

void GossipService::handle_digest_message(const asio::ip::udp::endpoint& sender,
                                            const uint8_t* payload,
                                            std::size_t payload_len,
                                            const std::string& signer_pubkey, Via via) {
    if (!tree_transfer_active()) return;  // retired, or this server holds no tree
    // Transport authorization before any transfer state is allocated: an
    // uncertified digest, or one off the signer's backbone address,
    // allocates nothing and triggers no request.
    if (!backbone_sender_verified(sender, signer_pubkey, via, "Digest")) return;

    try {
        auto j = json::parse(std::string_view{
            reinterpret_cast<const char*>(payload), payload_len});

        const auto their_pos = j.value("latest_pos", std::uint64_t{0});
        const auto their_generation = j.value("log_generation", std::string{});

        // Identity is the authenticated packet signer, not the NAT-able
        // endpoint.
        GossipPeer peer;
        if (auto peer_opt = find_peer_by_pubkey(signer_pubkey)) {
            peer = *peer_opt;
        } else {
            peer.pubkey = signer_pubkey;
            peer.endpoint = sender.address().to_string() + ":"
                                + std::to_string(sender.port());
            peer.last_seen = static_cast<std::uint64_t>(
                chrono::system_clock::to_time_t(chrono::system_clock::now()));
        }

        do_handle_digest(peer, their_pos, their_generation);

    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse digest from {}:{}: {}",
                      name(), sender.address().to_string(), sender.port(), e.what());
    }
}

void GossipService::handle_delta_request(const asio::ip::udp::endpoint& sender,
                                           const uint8_t* payload,
                                           std::size_t payload_len,
                                           const std::string& signer_pubkey, Via via) {
    if (!tree_transfer_active()) return;  // retired, or this server holds no tree
    // Data-returning path: same transport gate as digest and response.
    if (!backbone_sender_verified(sender, signer_pubkey, via, "DeltaRequest")) return;

    std::uint64_t nonce = 0, from_pos = 0;
    try {
        auto j = json::parse(std::string_view{
            reinterpret_cast<const char*>(payload), payload_len});
        nonce = j.value("nonce", std::uint64_t{0});
        from_pos = j.value("from_pos", std::uint64_t{0});
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse delta request from {}:{}: {}",
                      name(), sender.address().to_string(), sender.port(), e.what());
        return;
    }

    spdlog::debug("[{}] delta request from {} (nonce={}, from_pos={})",
                   name(), signer_pubkey, nonce, from_pos);

    json records = json::array();
    bool page_failed = false;
    std::string generation;
    std::uint64_t latest_pos = 0;
    // The page is bounded as the COMPLETE serialized response, envelope
    // included: the receiver rejects payloads above the same bound, so a
    // page that fits only its records would still be dropped. The envelope
    // is measured with "complete":false, its longest form.
    json response;
    response["nonce"] = nonce;
    response["from_pos"] = from_pos;
    response["complete"] = false;
    response["records"] = json::array();
    std::size_t envelope_bytes = 0;
    std::size_t content_bytes = 0;
    {
        std::lock_guard lock(transfer_mutex_);
        generation = pool_generation_;
        latest_pos = pool_latest_position_locked();
        response["generation"] = generation;
        response["latest_pos"] = latest_pos;
        envelope_bytes = response.dump().size();

        if (pool_available_) {
            auto it = pool_position_index_.upper_bound(from_pos);
            for (; it != pool_position_index_.end(); ++it) {
                if (records.size() >= kPageMaxRecords) break;
                const auto position = it->first;
                const auto& hash = it->second;

                // The per-record bound is checked before any read; the page
                // byte bound before appending.
                storage::FileStorageService::PoolRead result;
                auto text = storage_.read_pool_record(hash, kMaxRetainedRecordBytes, result);
                if (!text.has_value() ||
                    result == storage::FileStorageService::PoolRead::Oversized) {
                    // A retained record we cannot serve is a bounded transfer
                    // failure: the page stops here and positions beyond it are
                    // not served over it.
                    page_failed = true;
                    spdlog::error("[{}] pool record at position {} (hash {}) cannot "
                                  "be served; page incomplete", name(), position, hash);
                    break;
                }
                auto stored = json::parse(*text, nullptr, false);
                if (stored.is_discarded()) {
                    page_failed = true;
                    spdlog::error("[{}] pool record at position {} (hash {}) is not "
                                  "valid JSON; page incomplete", name(), position, hash);
                    break;
                }
                // The file may have changed since reconstruction: the
                // content must still match the indexed identifier, carry the
                // indexed position, and verify under the author signature.
                // Corruption at serve time is a bounded page failure, never
                // a served record.
                auto served = storage::FileStorageService::RetainedDelta::from_json(*text);
                const auto served_hash = served ? retained_record_hash(*served, crypto_)
                                                : std::nullopt;
                if (!served || served->position != position ||
                    !served_hash || *served_hash != hash ||
                    !retained_record_signature_ok(*served, crypto_)) {
                    page_failed = true;
                    spdlog::error("[{}] pool record at position {} (hash {}) no "
                                  "longer verifies against its identifier; page "
                                  "incomplete", name(), position, hash);
                    break;
                }
                json r;
                r["position"]       = stored["position"];
                r["record_hash"]    = stored["record_hash"];
                r["operation"]      = stored["operation"];
                r["target_node_id"] = stored["target_node_id"];
                r["node_data"]      = stored["node_data"];
                r["signer_pubkey"]  = stored["signer_pubkey"];
                r["signature"]      = stored["signature"];
                r["timestamp"]      = stored["timestamp"];
                const auto rsize = r.dump().size();
                // envelope_bytes includes an empty [] records array. Replacing
                // it with the candidate content adds rsize for the first
                // record and one comma plus rsize for each later record.
                if (envelope_bytes + content_bytes + rsize >
                    kPageMaxPayloadBytes) {
                    break;
                }
                records.push_back(std::move(r));
                content_bytes += rsize + 1;
            }
        }
    }

    response["complete"] = !page_failed;
    response["records"] = std::move(records);

    auto payload_str = response.dump();
    if (payload_str.size() > kPageMaxPayloadBytes) {
        // Unreachable: every page is bounded to the receiver limit,
        // envelope included. Refuse rather than emit an oversized page.
        spdlog::error("[{}] delta response to {} exceeds the payload bound "
                      "({} bytes); not sent", name(), signer_pubkey,
                      payload_str.size());
        return;
    }
    if (payload_str.size() > test_max_page_bytes_) {
        test_max_page_bytes_ = payload_str.size();
    }
    std::vector<uint8_t> pkt(payload_str.begin(), payload_str.end());
    // The request arrived on the backbone from the requester's backbone
    // address, so the page goes back the same way.
    (void)send_backbone_to(sender.address().to_string(), sender.port(),
                           GossipMsgType::DeltaResponse, pkt);
    spdlog::debug("[{}] delta page served to {} (from_pos={}, latest_pos={}, failed={})",
                   name(), signer_pubkey, from_pos, latest_pos, page_failed);
}

void GossipService::handle_delta_response(const asio::ip::udp::endpoint& sender,
                                            const std::string& sender_pubkey,
                                            const uint8_t* payload,
                                            std::size_t payload_len, Via via) {
    if (!tree_transfer_active()) return;  // retired, or this server holds no tree
    // Fail-closed gate, no tokens: state-mutating gossip ingress requires the
    // packet signer to be an enrolled peer with a root-signed certificate,
    // sending from its own backbone address. Gossip is Tier-2 transport and
    // never decides Tier 1 — that authority lives in the security plane
    // (SecurityEnvelope → SecurityRouter).
    if (!backbone_sender_verified(sender, sender_pubkey, via, "DeltaResponse")) return;

    try {
        // The receive side enforces the page bounds itself: a hostile or
        // buggy peer must not be able to make us allocate or parse beyond
        // them.
        if (payload_len > kPageMaxPayloadBytes) {
            spdlog::warn("[{}] delta response from {} exceeds the payload bound "
                          "({} > {} bytes) — dropped",
                          name(), sender_pubkey, payload_len, kPageMaxPayloadBytes);
            return;
        }

        json j = json::parse(std::string_view{
            reinterpret_cast<const char*>(payload), payload_len});
        if (!j.is_object()) {
            spdlog::warn("[{}] delta response from {} is not an object — dropped",
                          name(), sender_pubkey);
            return;
        }

        // The complete envelope is validated, with strict typed reads, before
        // any transfer state is touched and before the outstanding request
        // can be consumed. value() would throw on a mistyped present field;
        // u64_field refuses instead.
        std::uint64_t nonce = 0, from_pos = 0, latest_pos = 0;
        if (!u64_field(j, "nonce", nonce) ||
            !u64_field(j, "from_pos", from_pos) ||
            !u64_field(j, "latest_pos", latest_pos)) {
            spdlog::warn("[{}] delta response from {} has malformed envelope "
                          "fields — dropped", name(), sender_pubkey);
            return;
        }
        std::string generation;
        if (j.contains("generation")) {
            if (!j["generation"].is_string() ||
                j["generation"].get<std::string>().size() > 128) {
                spdlog::warn("[{}] delta response from {} has a malformed "
                              "generation field — dropped", name(), sender_pubkey);
                return;
            }
            generation = j["generation"].get<std::string>();
        }
        bool complete = true;
        if (j.contains("complete")) {
            if (!j["complete"].is_boolean()) {
                spdlog::warn("[{}] delta response from {} has a malformed complete "
                              "field — dropped", name(), sender_pubkey);
                return;
            }
            complete = j["complete"].get<bool>();
        }
        if (!j.contains("records") || !j["records"].is_array()) {
            spdlog::warn("[{}] delta response from {} has no records array — dropped",
                          name(), sender_pubkey);
            return;
        }
        const auto& records = j["records"];
        if (records.size() > kPageMaxRecords) {
            spdlog::warn("[{}] delta response from {} carries more than {} records "
                          "— dropped", name(), sender_pubkey, kPageMaxRecords);
            return;
        }

        // Bind the response to the outstanding request: the authenticated
        // peer, the nonce, the requested generation, and the requested
        // position. A late response after a generation reset is dropped, not
        // merged; an EXPIRED request is dropped with its slot freed and
        // changes nothing — retained records, cursors, nothing.
        bool bound = false;
        {
            std::lock_guard lock(transfer_mutex_);
            auto it = outstanding_.find(sender_pubkey);
            if (it == outstanding_.end()) {
                spdlog::warn("[{}] unsolicited delta response from {} — no outstanding "
                              "request; dropped", name(), sender_pubkey);
                return;
            }
            const auto& req = it->second;
            if (req.deadline_ms < steady_ms()) {
                outstanding_.erase(it);
                spdlog::warn("[{}] delta response from {} arrived after the request "
                              "deadline — dropped", name(), sender_pubkey);
                return;
            }
            bound = (nonce == req.nonce && from_pos == req.from_pos &&
                     generation == req.generation);
            if (!bound) {
                // A stale answer does not consume the real request: the
                // in-flight answer can still bind to the outstanding slot.
                spdlog::warn("[{}] stale delta response from {} (nonce/generation/"
                              "position mismatch); dropped", name(), sender_pubkey);
            } else {
                outstanding_.erase(it);
            }
        }
        if (!bound) return;

        // Admit each record. The cursor advances only over the contiguous
        // accepted prefix: final refusals and duplicates advance it, retryable
        // refusals stop it, and a gap is a bounded transfer failure that never
        // advances past the missing record.
        bool contiguous = true;
        std::uint64_t cursor_after = from_pos;
        std::uint64_t expected = from_pos;
        for (const auto& r : records) {
            if (!r.is_object()) { contiguous = false; break; }
            std::uint64_t pos = 0;
            if (!u64_field(r, "position", pos)) {
                spdlog::warn("[{}] delta response from {} has a record with a "
                              "malformed position — page not advanced further",
                              name(), sender_pubkey);
                contiguous = false;
                break;
            }
            if (pos <= expected) {
            spdlog::warn("[{}] non-increasing position {} in page from {} — page "
                          "inconsistent; not advancing further",
                          name(), pos, sender_pubkey);
            contiguous = false;
            break;
        }
        if (pos != expected + 1) {
            spdlog::warn("[{}] gap in page from {} at position {} (expected {}) — "
                          "transfer failure; not advancing past it",
                          name(), sender_pubkey, pos, expected + 1);
            contiguous = false;
            break;
        }
            expected = pos;
            const auto admission = admit_received_record(r);
            if (admission == Admission::Accepted || admission == Admission::Duplicate ||
                admission == Admission::RefusedFinal) {
                cursor_after = expected;
                continue;
            }
            contiguous = false;  // RefusedRetryable: stall, do not advance
            break;
        }

    // Publish the cursor under the generation binding.
    bool advanced = false;
    bool caught_up = false;
    std::uint64_t cursor_now = from_pos;
    {
        std::lock_guard lock(transfer_mutex_);
        auto it = peer_logs_.find(sender_pubkey);
        if (it == peer_logs_.end() || it->second.generation != generation) {
            // Late response after a generation reset (or unknown peer): no
            // cursor may move.
            return;
        }
        auto& st = it->second;
        if (contiguous && cursor_after > st.cursor) {
            st.cursor = cursor_after;
            advanced = true;
        }
        cursor_now = st.cursor;
        if (advanced) {
            st.stall = 0;
        } else {
            st.stall += 1;
            if (st.stall >= kStallBudget) {
                st.stall = 0;
                st.backoff_until_ms = steady_ms() + kBackoffMs;
                spdlog::warn("[{}] delta transfer from {} stalled ({} consecutive "
                              "pages without progress); backing off {} ms",
                              name(), sender_pubkey, kStallBudget, kBackoffMs);
            }
        }
        caught_up = st.cursor >= latest_pos;
    }

    // Continue the session: only when we advanced, the page was clean, and
    // the sender has more to give.
    if (advanced && complete && contiguous && !caught_up) {
        std::string ep;
        std::uint64_t next_cursor = 0;
        bool in_backoff = false;
        {
            std::lock_guard lock(transfer_mutex_);
            auto it = peer_logs_.find(sender_pubkey);
            if (it != peer_logs_.end()) {
                in_backoff = it->second.backoff_until_ms > steady_ms();
                next_cursor = it->second.cursor;
            }
        }
        if (!in_backoff) maybe_request_from(sender_pubkey, next_cursor);
    }

        spdlog::info("[{}] delta page from {}: {} record(s), cursor now {} (latest {})",
                       name(), sender_pubkey, records.size(), cursor_now, latest_pos);
    } catch (const std::exception& e) {
        // Malformed input must not escape the receive callback: a throw out
        // of an asio completion handler terminates the process. Whatever
        // was safely retained before the failure stays retained; the rest of
        // the page is dropped.
        spdlog::error("[{}] delta response from {} failed to process: {} — the "
                      "rest of the page is dropped", name(), sender_pubkey, e.what());
    }
}

void GossipService::handle_anti_entropy(const asio::ip::udp::endpoint& sender,
                                          const uint8_t* /*payload*/,
                                          std::size_t /*payload_len*/) {
    // Anti-entropy: full state comparison — placeholder for future implementation
    spdlog::debug("[{}] anti-entropy request from {}:{} (not yet implemented)",
                   name(), sender.address().to_string(), sender.port());
}

void GossipService::handle_peer_exchange(const asio::ip::udp::endpoint& sender,
                                           const uint8_t* payload,
                                           std::size_t payload_len) {
    try {
        auto j = json::parse(std::string_view{
            reinterpret_cast<const char*>(payload), payload_len});

        if (!j.contains("peers") || !j["peers"].is_array()) {
            return;
        }

        // Check if this is a response (don't respond to responses to prevent infinite loop)
        const bool is_response = j.value("is_response", false);

        std::size_t added = 0;
        for (const auto& p : j["peers"]) {
            auto pk = p.value("pubkey", "");
            auto ep = p.value("endpoint", "");
            auto region = p.value("region", "");
            if (pk.empty() || ep.empty()) continue;

            // Don't add ourselves
            if (pk == crypto::to_base64(keypair_.public_key)) continue;

            // Check if we already know this peer
            bool known = false;
            {
                std::lock_guard lock(peers_mutex_);
                known = std::any_of(peers_.begin(), peers_.end(),
                    [&](const GossipPeer& existing) { return existing.pubkey == pk; });
            }

            if (!known) {
                do_add_peer(ep, pk);
                ++added;
            }

            // Learn the peer's region from the relay so this node can hand a
            // client its SEIP FQDN without a direct hello. Only fill a blank
            // region: a value learned directly outranks a relayed one.
            if (!region.empty()) {
                std::lock_guard lock(peers_mutex_);
                auto it = std::find_if(peers_.begin(), peers_.end(),
                    [&](const GossipPeer& e) { return e.pubkey == pk; });
                if (it != peers_.end() && it->region.empty()) it->region = region;
            }

            // A relayed certificate is candidate data: it counts only after
            // the same full verification a direct hello gets. Adopting it
            // here is what lets a delta's AUTHOR be certified even when the
            // author is not a direct peer of this node.
            adopt_relayed_certificate(pk, p.value("certificate_json", ""));
        }

        if (added > 0) {
            spdlog::info("[{}] peer exchange from {}:{}: added {} new peers",
                          name(), sender.address().to_string(), sender.port(), added);
        }

        // Only respond if this was an initial request (not a response)
        if (!is_response) {
            auto our_peers = random_peers(10);
            json response;
            json peers_array = json::array();
            for (const auto& p : our_peers) {
                json peer_j;
                peer_j["pubkey"]           = p.pubkey;
                // Only relay an advertised endpoint we confirmed against the
                // peer's real UDP source; an unconfirmed advertisement is
                // attacker-controlled and would steer third parties at an
                // arbitrary address (reflection). Fall back to the observed
                // source otherwise.
                peer_j["endpoint"]         = (p.advertised_confirmed &&
                                              !p.advertised_endpoint.empty())
                                                 ? p.advertised_endpoint
                                                 : p.endpoint;
                peer_j["http_port"]        = p.http_port;
                peer_j["certificate_json"] = p.certificate_json;
                peer_j["region"]           = p.region;
                peers_array.push_back(std::move(peer_j));
            }
            response["peers"] = std::move(peers_array);
            response["is_response"] = true;

            auto payload_str = response.dump();
            std::vector<uint8_t> payload_bytes(payload_str.begin(), payload_str.end());
            send_packet(sender, GossipMsgType::PeerExchange, payload_bytes);
        }

    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse peer exchange from {}:{}: {}",
                      name(), sender.address().to_string(), sender.port(), e.what());
    }
}

// ---------------------------------------------------------------------------
// Gossip timer
// ---------------------------------------------------------------------------

void GossipService::start_gossip_timer() {
    gossip_timer_.expires_after(chrono::seconds(5));
    gossip_timer_.async_wait([this](const asio::error_code& ec) {
        if (!ec) {
            on_gossip_tick();
            start_gossip_timer();
        }
        // If ec == operation_aborted, timer was cancelled (shutdown)
    });
}

void GossipService::on_gossip_tick() {
    // Deferred NS slot work: a claim deferred until slot state synced (or a
    // slot lost to a pinned claimant) is re-attempted each tick until this
    // node holds a slot again; an opt-out node releases any slot it holds.
    bool retry_claim = false;
    uint8_t slot_to_release = 0;
    {
        std::lock_guard lock(mesh_state_mutex_);
        retry_claim = ns_claim_pending_ && ns_state_synced_ &&
                      !our_ns_slot_.has_value() && !ns_claim_ip_.empty();
        if (ns_opt_out_ && our_ns_slot_.has_value()) {
            slot_to_release = *our_ns_slot_;
        }
    }
    if (retry_claim) try_claim_ns_slot(ns_claim_ip_);
    if (slot_to_release != 0) release_ns_slot(slot_to_release);

    // One-shot startup claim refresh: restarting/empty nodes must re-learn
    // slot state the mesh already holds. Re-encoding the stored struct is
    // byte-identical (deterministic encoding), so the holder's original
    // signature stays valid and holders re-learn their own slot via the
    // existing self-relearn rule — enabling the opt-out tick release.
    std::vector<NsSlotClaimData> refresh_claims;
    {
        std::lock_guard lock(mesh_state_mutex_);
        if (ns_state_synced_ && !ns_refresh_sent_) {
            ns_refresh_sent_ = true;
            for (const auto& s : ns_slots_) {
                if (s.slot > 0 && !s.server_pubkey.empty())
                    refresh_claims.push_back(s);
            }
        }
    }
    if (!refresh_claims.empty()) {
        spdlog::info("[{}] NS slot state refresh: re-broadcasting {} claim(s)",
                     name(), refresh_claims.size());
        for (const auto& c : refresh_claims) broadcast_ns_slot_claim(c);
    }

    // Re-introduce ourselves (ServerHello) to any peer we haven't handshaked with
    // yet — e.g. seeds added after startup by background DNS discovery, or peers
    // that were unreachable during the initial hello. Once a peer responds its
    // certificate_json is populated and we stop. Self-seeds are dropped by the
    // identity guard in handle_server_hello.
    if (our_certificate_) {
        std::vector<std::string> pending;
        {
            std::lock_guard lock(peers_mutex_);
            for (const auto& p : peers_) {
                if (p.certificate_json.empty()) pending.push_back(p.endpoint);
            }
        }
        if (!pending.empty()) {
            json hello = *our_certificate_;
            {
                std::lock_guard lock(mesh_state_mutex_);
                if (!our_region_.empty()) hello["region"] = our_region_;
                if (!our_advertised_endpoint_.empty())
                    hello["advertised_endpoint"] = our_advertised_endpoint_;
            }
            auto hello_str = hello.dump();
            std::vector<uint8_t> hello_bytes(hello_str.begin(), hello_str.end());
            for (const auto& ep : pending) {
                if (auto target = parse_endpoint(ep)) {
                    send_packet(*target, GossipMsgType::ServerHello, hello_bytes);
                }
            }
        }
    }

    // v0.9.4 fix 4: ask one handshaked peer for its peer list so this node
    // discovers peers it was never told about (e.g. cross-region joiners).
    // Internal cadence: at most one request per 60 s; a peer is not
    // re-requested within 300 s so requests round-robin over the mesh.
    // Relay safety (relayed certificates are fully verified on adoption, only
    // source-confirmed endpoints are relayed) lives in handle_peer_exchange
    // and is unchanged here.
    {
        GossipPeer target;
        std::chrono::steady_clock::time_point target_last{};
        bool have_target = false;
        const auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard lock(peers_mutex_);
            if (now - last_peer_exchange_tick_ >= std::chrono::seconds(60)) {
                for (const auto& p : peers_) {
                    if (p.certificate_json.empty()) continue;  // not handshaked
                    const auto it = peer_exchange_last_.find(p.pubkey);
                    const auto last = (it != peer_exchange_last_.end())
                        ? it->second : std::chrono::steady_clock::time_point{};
                    if (now - last < std::chrono::seconds(300)) continue;  // cooldown
                    // Oldest last-request wins; a tie keeps the first-listed peer.
                    if (!have_target || last < target_last) {
                        target = p;
                        target_last = last;
                        have_target = true;
                    }
                }
            }
        }
        if (have_target) {
            if (auto target_ep = parse_endpoint(target.endpoint)) {
                std::lock_guard lock(peers_mutex_);
                last_peer_exchange_tick_ = now;
                peer_exchange_last_[target.pubkey] = now;
                // The empty peers array is load-bearing: the receiver drops
                // any payload without a peers array before the is_response
                // dispatch, so a bare {"is_response": false} would elicit no reply.
                json request;
                request["is_response"] = false;
                request["peers"] = json::array();
                auto request_str = request.dump();
                std::vector<uint8_t> request_bytes(request_str.begin(), request_str.end());
                send_packet(*target_ep, GossipMsgType::PeerExchange, request_bytes);
                spdlog::debug("[{}] initiated peer exchange with {}", name(), target.endpoint);
            }
        }
    }

    // Backbone claims and DNS catch-up keep their own cadence; the first tick
    // runs both.
    {
        const auto now = std::chrono::steady_clock::now();
        if (now - last_backbone_announce_ >= kBackboneAnnounceInterval) {
            last_backbone_announce_ = now;
            announce_backbone_claim(std::nullopt);
        }
        if (now - last_dns_sync_digest_ >= kDnsSyncDigestInterval) {
            last_dns_sync_digest_ = now;
            send_sync_digests();
        }
        if (dns_replica_ && now - last_tombstone_prune_ >= kTombstonePruneInterval) {
            last_tombstone_prune_ = now;
            const uint64_t now_s = unix_ms() / 1000;
            const uint64_t window = std::chrono::seconds(kTombstoneRetention).count();
            if (now_s > window) {
                if (const auto n = dns_replica_->prune_tombstones(now_s - window)) {
                    spdlog::info("[{}] expired {} DNS removal marker(s)", name(), n);
                }
            }
            // Link token entries carry the token's expiry as their timestamp.
            if (link_replica_ && now_s > auth::kLinkTokenRetentionSec) {
                (void)link_replica_->prune_expired(now_s - auth::kLinkTokenRetentionSec);
            }
        }
        if (now - last_dns_replica_save_ >= kDnsReplicaSaveInterval) {
            last_dns_replica_save_ = now;
            save_dns_replica();
            save_account_replica();
            save_link_replica();
        }
    }

    GossipPeer chosen;

    {
        std::lock_guard lock(peers_mutex_);

        // Tree digests travel only on the backbone, so pick among peers
        // with a ready backbone path.
        std::vector<const GossipPeer*> ready;
        for (const auto& p : peers_) {
            if (backbone_path_ready_locked(p)) ready.push_back(&p);
        }
        if (ready.empty()) {
            return;
        }

        // Pick a random peer
        std::uniform_int_distribution<std::size_t> dist(0, ready.size() - 1);
        {
            std::lock_guard rng_lock(rng_mutex_);
            chosen = *ready[dist(rng_)];
        }
    }

    // Send digest outside of the lock to avoid holding it during I/O. In ops
    // mode the transfer pool is retired, and a server that holds no tree
    // keeps no pool; neither sends anything.
    if (tree_transfer_active()) do_send_digest(chosen);
}

// ---------------------------------------------------------------------------
// Packet construction and sending
// ---------------------------------------------------------------------------

std::vector<uint8_t> GossipService::build_signed_packet(GossipMsgType msg_type,
                                                       const std::vector<uint8_t>& payload) const {
    // Build packet: header + payload + signature
    GossipPacketHeader header{};
    header.magic = kGossipMagic;
    header.version = kGossipVersion;
    header.msg_type = msg_type;
    std::memcpy(header.sender_pubkey, keypair_.public_key.data(),
                crypto::kEd25519PublicKeySize);
    if (payload.size() > 65000) {
        spdlog::error("[{}] payload too large ({} bytes) for gossip packet", name(), payload.size());
        return {};
    }
    header.payload_length = static_cast<uint16_t>(payload.size());

    // Assemble unsigned packet (header + payload)
    std::vector<uint8_t> packet(kGossipHeaderSize + payload.size() + kGossipSignatureSize);
    std::memcpy(packet.data(), &header, kGossipHeaderSize);

    if (!payload.empty()) {
        std::memcpy(packet.data() + kGossipHeaderSize, payload.data(), payload.size());
    }

    // Sign header + payload
    auto message_span = std::span<const uint8_t>{
        packet.data(), kGossipHeaderSize + payload.size()};
    auto signature = crypto_.ed25519_sign(keypair_.private_key, message_span);

    // Append signature
    std::memcpy(packet.data() + kGossipHeaderSize + payload.size(),
                signature.data(), kGossipSignatureSize);
    return packet;
}

void GossipService::send_packet(const asio::ip::udp::endpoint& target,
                                  GossipMsgType msg_type,
                                  const std::vector<uint8_t>& payload) {
    auto packet = build_signed_packet(msg_type, payload);
    if (packet.empty()) return;

    // Send asynchronously
    auto send_buf = std::make_shared<std::vector<uint8_t>>(std::move(packet));
    socket_.async_send_to(
        asio::buffer(*send_buf), target,
        [send_buf, this, target](const asio::error_code& ec, std::size_t /*bytes*/) {
            // Tracked #9: rate-limited per destination; only failures pay.
            if (ec) {
                note_send_failure(target.address().to_string() + ":" +
                                      std::to_string(target.port()),
                                  ec.message());
            }
        });
}

bool GossipService::send_backbone_packet(const GossipPeer& peer, GossipMsgType msg_type,
                                         const std::vector<uint8_t>& payload) {
    if (!vnet_ || !backbone_bound_.load() || peer.backbone_ip.empty()) return false;
    // The peer binds its virtual gossip port to the same number as its
    // public gossip port.
    const auto colon = peer.endpoint.rfind(':');
    if (colon == std::string::npos) return false;
    uint16_t dst_port = 0;
    try {
        const auto v = std::stoul(peer.endpoint.substr(colon + 1));
        if (v == 0 || v > 65535) return false;
        dst_port = static_cast<uint16_t>(v);
    } catch (...) {
        return false;
    }
    return send_backbone_to(peer.backbone_ip, dst_port, msg_type, payload);
}

bool GossipService::send_backbone_to(const std::string& dst_ip, uint16_t dst_port,
                                     GossipMsgType msg_type,
                                     const std::vector<uint8_t>& payload) {
    if (!vnet_ || !backbone_bound_.load() || dst_ip.empty() || dst_port == 0) return false;
    std::string src_ip;
    {
        std::lock_guard lock(mesh_state_mutex_);
        src_ip = our_backbone_ip_;
    }
    const auto packet = build_signed_packet(msg_type, payload);
    if (packet.empty()) return false;
    if (packet.size() > vnet_->max_udp_payload()) {
        spdlog::warn("[{}] backbone packet type {} too large ({} > {} bytes); not sent",
                     name(), gossip::gossip_msg_type_name(static_cast<uint8_t>(msg_type)),
                     packet.size(),
                     vnet_->max_udp_payload());
        return false;
    }
    asio::error_code ec;
    const uint16_t src_port = socket_.local_endpoint(ec).port();
    if (ec) return false;
    return vnet_->send_udp(src_ip, src_port, dst_ip, dst_port, packet);
}

// ---------------------------------------------------------------------------
// Peer persistence
// ---------------------------------------------------------------------------

void to_json(nlohmann::json& j, const GossipPeer& p) {
    j = json{
        {"pubkey",              p.pubkey},
        {"endpoint",            p.endpoint},
        {"advertised_endpoint", p.advertised_endpoint},
        {"http_port",           p.http_port},
        {"last_seen",           p.last_seen},
        {"reputation",          p.reputation},
        {"certificate_json",    p.certificate_json},
    };
}

void from_json(const nlohmann::json& j, GossipPeer& p) {
    // Same .value(field, default) defaults the inline load code has always
    // applied: a missing field takes the schema default, never an error.
    p.pubkey              = j.value("pubkey", "");
    p.endpoint            = j.value("endpoint", "");
    p.advertised_endpoint = j.value("advertised_endpoint", "");
    p.http_port           = j.value("http_port", uint16_t{9100});
    p.last_seen           = j.value("last_seen", uint64_t{0});
    p.reputation          = j.value("reputation", 1.0f);
    p.certificate_json    = j.value("certificate_json", "");
}

void GossipService::load_peers() {
    std::lock_guard lock(peers_mutex_);
    // Do NOT clear: seed peers added (with empty pubkey) before start() must
    // survive so the startup ServerHello reaches them. Merge by endpoint.
    std::unordered_set<std::string> known_endpoints;
    for (const auto& p : peers_) known_endpoints.insert(p.endpoint);

    auto envelope = storage_.read_file("identity", "peers.json");
    if (!envelope) {
        spdlog::info("[{}] no peers.json found ({} seed peer(s) present)",
                     name(), peers_.size());
        return;
    }

    try {
        auto j = json::parse(envelope->data);
        if (!j.contains("peers") || !j["peers"].is_array()) {
            spdlog::warn("[{}] peers.json has invalid format", name());
            return;
        }

        for (const auto& p : j["peers"]) {
            GossipPeer peer = p.get<GossipPeer>();

            if (peer.pubkey.empty() || peer.endpoint.empty() ||
                !known_endpoints.insert(peer.endpoint).second) {
                continue;
            }

            // A revoked pubkey must not be resurrected from disk. The revoked
            // set is loaded in load_server_certificate(), which on_start runs
            // before this function, so the check is against the persisted
            // revocation list.
            if (is_revoked(peer.pubkey)) {
                spdlog::warn("[{}] dropping persisted peer {} — pubkey is "
                             "revoked", name(), peer.pubkey);
                continue;
            }

            // Re-verify a stored certificate with the same path the adopt
            // path uses. The root pubkey and network id are the anchors;
            // without them verification is impossible, so the stored value is
            // left in place — every use site still fails closed (verify_cert_core
            // rejects an empty network, and peer_certificate_is_root_signed
            // requires the root pubkey).
            if (!peer.certificate_json.empty() && has_root_pubkey_ &&
                !expected_network_id_.empty()) {
                bool valid = false;
                try {
                    auto cert = json::parse(peer.certificate_json)
                                    .get<ServerCertificate>();
                    valid = cert.server_pubkey == peer.pubkey &&
                            verify_cert_core(cert);
                } catch (...) {
                    valid = false;
                }
                if (!valid) {
                    // Keep the peer but drop the certificate: an uncertified
                    // peer is a valid tracked state elsewhere (peer exchange
                    // and add_peer accept peers with no certificate) — only the
                    // unverified certificate is discarded. verify_cert_core
                    // already logged the specific reason.
                    spdlog::warn("[{}] dropping unverifiable stored "
                                 "certificate for peer {}", name(),
                                 peer.pubkey);
                    peer.certificate_json.clear();
                }
            }

            peers_.push_back(std::move(peer));
        }

        spdlog::info("[{}] {} peer(s) after loading storage", name(), peers_.size());

    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse peers.json: {}", name(), e.what());
    }
}

void GossipService::save_peers() {
    std::lock_guard lock(peers_mutex_);

    json j;
    json peers_array = json::array();
    for (const auto& p : peers_) {
        peers_array.push_back(json(p));
    }
    j["peers"] = std::move(peers_array);

    storage::SignedEnvelope envelope;
    envelope.type = "peer_list";
    envelope.data = j.dump();
    envelope.signer_pubkey = "ed25519:" + crypto::to_base64(keypair_.public_key);
    envelope.timestamp = static_cast<uint64_t>(
        chrono::system_clock::to_time_t(chrono::system_clock::now()));

    // Sign the peer list data
    auto data_bytes = std::vector<uint8_t>(envelope.data.begin(), envelope.data.end());
    auto sig = crypto_.ed25519_sign(keypair_.private_key, data_bytes);
    envelope.signature = crypto::to_base64(sig);

    if (storage_.write_file("identity", "peers.json", envelope)) {
        spdlog::debug("[{}] saved {} peers to storage", name(), peers_.size());
    } else {
        spdlog::warn("[{}] failed to save peers to storage", name());
    }
}

void GossipService::load_ns_slots() {
    std::lock_guard lock(mesh_state_mutex_);

    auto envelope = storage_.read_file("identity", "ns_slots.json");
    if (!envelope) return;

    try {
        auto j = json::parse(envelope->data);
        if (!j.contains("slots") || !j["slots"].is_array()) {
            spdlog::warn("[{}] ns_slots.json has invalid format", name());
            return;
        }

        const auto& arr = j["slots"];
        for (size_t i = 0; i < arr.size() && i < ns_slots_.size(); ++i) {
            if (!arr[i].is_object()) continue;
            const auto& e = arr[i];
            NsSlotClaimData s;
            s.slot          = e.value("slot", uint8_t{0});
            s.server_pubkey = e.value("server_pubkey", "");
            s.server_ip     = e.value("server_ip", "");
            s.region        = e.value("region", "");
            s.timestamp     = e.value("timestamp", uint64_t{0});
            s.signature     = e.value("signature", "");
            s.pinned        = e.value("pinned", false);
            // A cleared slot is persisted as null and never restored.
            if (s.slot == 0 || s.server_pubkey.empty()) continue;
            ns_slots_[i] = s;
        }

        if (j.contains("our_slot") && j["our_slot"].is_number_integer()) {
            const uint8_t slot = j["our_slot"].get<uint8_t>();
            // Fail closed: our_ns_slot_ is trusted only when the stored
            // table agrees the slot is held by this server's key.
            if (slot >= 1 && slot <= 9 &&
                ns_slots_[slot - 1].server_pubkey ==
                    crypto::to_base64(keypair_.public_key)) {
                our_ns_slot_ = slot;
            }
        }

        // Do NOT set ns_state_synced_: the loaded table is our own memory,
        // not mesh evidence. The gate must open from a live accepted
        // ServerHello or applied claim (fail closed).
        spdlog::info("[{}] loaded NS slot state (held: {})", name(),
                     our_ns_slot_.has_value()
                         ? std::to_string(*our_ns_slot_)
                         : std::string("none"));
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse ns_slots.json: {}", name(), e.what());
    }
}

void GossipService::save_ns_slots() {
    // mesh_state_mutex_ is taken here, like save_peers takes peers_mutex_;
    // callers must run OUTSIDE the mesh lock.
    std::lock_guard lock(mesh_state_mutex_);

    json j;
    if (our_ns_slot_.has_value()) j["our_slot"] = *our_ns_slot_;
    json slots_array = json::array();
    for (const auto& s : ns_slots_) {
        if (s.slot == 0 || s.server_pubkey.empty()) {
            slots_array.push_back(nullptr);
            continue;
        }
        json e;
        e["slot"]          = s.slot;
        e["server_pubkey"] = s.server_pubkey;
        e["server_ip"]     = s.server_ip;
        e["region"]        = s.region;
        e["timestamp"]     = s.timestamp;
        e["signature"]     = s.signature;
        // Mirror the wire scheme: only pinned entries carry the key.
        if (s.pinned) e["pinned"] = true;
        slots_array.push_back(std::move(e));
    }
    j["slots"] = std::move(slots_array);

    storage::SignedEnvelope envelope;
    envelope.type = "ns_slot_state";
    envelope.data = j.dump();
    envelope.signer_pubkey = "ed25519:" + crypto::to_base64(keypair_.public_key);
    envelope.timestamp = static_cast<uint64_t>(
        chrono::system_clock::to_time_t(chrono::system_clock::now()));

    // Sign the slot state data
    auto data_bytes = std::vector<uint8_t>(envelope.data.begin(), envelope.data.end());
    auto sig = crypto_.ed25519_sign(keypair_.private_key, data_bytes);
    envelope.signature = crypto::to_base64(sig);

    if (storage_.write_file("identity", "ns_slots.json", envelope)) {
        spdlog::debug("[{}] saved NS slot state to storage", name());
    } else {
        spdlog::warn("[{}] failed to save NS slot state to storage", name());
    }
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

std::optional<asio::ip::udp::endpoint>
GossipService::parse_endpoint(std::string_view endpoint_str) {
    // Expected format: "ip:port"
    const auto colon = endpoint_str.rfind(':');
    if (colon == std::string_view::npos) {
        return std::nullopt;
    }

    const auto address_str = endpoint_str.substr(0, colon);
    const auto port_str    = endpoint_str.substr(colon + 1);

    try {
        auto address = asio::ip::make_address(std::string(address_str));
        const auto port = static_cast<uint16_t>(std::stoul(std::string(port_str)));
        return udp::endpoint{address, port};
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<GossipPeer>
GossipService::find_peer_by_endpoint(const asio::ip::udp::endpoint& ep) const {
    const auto endpoint_str = ep.address().to_string() + ":" + std::to_string(ep.port());

    std::lock_guard lock(peers_mutex_);
    auto it = std::find_if(peers_.begin(), peers_.end(),
        [&](const GossipPeer& p) { return p.endpoint == endpoint_str; });

    if (it != peers_.end()) {
        return *it;
    }
    return std::nullopt;
}

bool GossipService::verify_packet_signature(const uint8_t* data,
                                              std::size_t total_len) const {
    if (total_len < kGossipHeaderSize + kGossipSignatureSize) {
        return false;
    }

    // Extract sender's public key from header
    const auto* header = reinterpret_cast<const GossipPacketHeader*>(data);
    crypto::Ed25519PublicKey sender_pk{};
    std::memcpy(sender_pk.data(), header->sender_pubkey, crypto::kEd25519PublicKeySize);

    // The signed message is header + payload (everything except the trailing signature)
    const auto message_len = total_len - kGossipSignatureSize;
    auto message = std::span<const uint8_t>{data, message_len};

    // Extract the signature (last 64 bytes)
    crypto::Ed25519Signature sig{};
    std::memcpy(sig.data(), data + message_len, kGossipSignatureSize);

    return crypto_.ed25519_verify(sender_pk, message, sig);
}

std::vector<GossipPeer> GossipService::random_peers(std::size_t count) const {
    std::lock_guard lock(peers_mutex_);

    if (peers_.size() <= count) {
        return peers_;
    }

    // Fisher-Yates partial shuffle to pick `count` random peers
    std::vector<GossipPeer> result = peers_;
    {
        std::lock_guard rng_lock(rng_mutex_);
        for (std::size_t i = 0; i < count; ++i) {
            std::uniform_int_distribution<std::size_t> dist(i, result.size() - 1);
            std::swap(result[i], result[dist(rng_)]);
        }
    }
    result.resize(count);
    return result;
}

// ---------------------------------------------------------------------------
// Server certificate verification
// ---------------------------------------------------------------------------

void GossipService::load_server_certificate() {
    // Load our server certificate
    auto cert_env = storage_.read_file("identity", "server_cert.json");
    if (cert_env) {
        try {
            auto j = json::parse(cert_env->data);
            auto cert = j.get<ServerCertificate>();
            std::string server_id = cert.server_id;
            {
                std::lock_guard lock(peers_mutex_);
                our_certificate_ = std::move(cert);
            }
            spdlog::info("[{}] loaded server certificate (id: {})",
                          name(), server_id);
        } catch (const std::exception& e) {
            spdlog::warn("[{}] failed to parse server certificate: {}", name(), e.what());
        }
        // A certificate written before platform_class/expected_measurement/
        // approved_binary_hash joined the canonical form still PARSES (from_json is
        // all `if (contains)`) and then fails verify_cert_core on the signature.
        // Say so here, or it gets debugged as a root-key mismatch.
        std::lock_guard lock(peers_mutex_);
        if (our_certificate_ && our_certificate_->platform_class.empty() &&
            !our_certificate_->tpm_ak_pubkey.empty()) {
            spdlog::warn("[{}] our certificate predates the platform_class schema — its "
                          "signature will not verify against the current canonical form. "
                          "Re-enroll: --enroll-server <own gossip pubkey> <server-id> "
                          "--enroll-platform-class <class> --enroll-measurement <hex>", name());
        }
    } else {
        spdlog::warn("[{}] no server certificate found — gossip peer verification will be limited", name());
    }

    // Load revoked servers list
    auto revoked_env = storage_.read_file("identity", "revoked_servers.json");
    if (revoked_env) {
        try {
            auto j = json::parse(revoked_env->data);
            if (j.is_array()) {
                for (const auto& pk : j) {
                    if (pk.is_string()) revoked_pubkeys_.insert(pk.get<std::string>());
                }
            }
            spdlog::info("[{}] loaded {} revoked server pubkeys", name(), revoked_pubkeys_.size());
        } catch (...) {}
    }
}

bool GossipService::verify_server_certificate(const ServerCertificate& cert) const {
    // NO fail-open, matching verify_identity_binding below: without a root pubkey
    // there is nothing to anchor trust to, so every certificate is rejected.
    if (!has_root_pubkey_) {
        spdlog::warn("[{}] certificate rejected: no root pubkey configured, nothing to "
                      "anchor trust to", name());
        return false;
    }
    return verify_cert_core(cert);
}

bool GossipService::verify_identity_binding(const ServerCertificate& cert) const {
    // Routed-flow trust anchor: NO fail-open. A node that cannot anchor the root
    // of trust must reject every binding — otherwise a malicious coordinator
    // could substitute a Noise static and MITM the E2E session.
    if (!has_root_pubkey_) {
        spdlog::warn("[{}] identity-binding rejected: no root pubkey configured", name());
        return false;
    }
    return verify_cert_core(cert);
}

bool GossipService::verify_cert_core(const ServerCertificate& cert) const {
    // The certificate must name THIS network. Two deployments sharing a root
    // key by accident are still two networks, and a certificate with no
    // network at all validates nowhere — there is no unbound acceptance path.
    if (expected_network_id_.empty() || cert.network_id != expected_network_id_) {
        spdlog::warn("[{}] certificate network binding rejected for {}", name(),
                     cert.server_id);
        return false;
    }

    // Check issuer matches our root pubkey
    auto issuer_bytes = crypto::from_base64(cert.issuer_pubkey);
    if (issuer_bytes.size() != crypto::kEd25519PublicKeySize) {
        spdlog::warn("[{}] certificate has invalid issuer pubkey size", name());
        return false;
    }
    crypto::Ed25519PublicKey issuer_pk{};
    std::memcpy(issuer_pk.data(), issuer_bytes.data(), crypto::kEd25519PublicKeySize);
    if (issuer_pk != root_pubkey_) {
        spdlog::warn("[{}] certificate issuer does not match root pubkey", name());
        return false;
    }

    // Check expiry
    if (cert.expires_at != 0) {
        auto now = static_cast<uint64_t>(
            chrono::system_clock::to_time_t(chrono::system_clock::now()));
        if (now > cert.expires_at) {
            spdlog::warn("[{}] certificate for {} has expired", name(), cert.server_id);
            return false;
        }
    }

    // Check revocation
    if (is_revoked(cert.server_pubkey)) {
        spdlog::warn("[{}] certificate for {} has been revoked", name(), cert.server_id);
        return false;
    }

    // Verify Ed25519 signature
    auto canonical = canonical_cert_json(cert);
    auto canonical_bytes = std::vector<uint8_t>(canonical.begin(), canonical.end());
    auto sig_bytes = crypto::from_base64(cert.signature);
    if (sig_bytes.size() != crypto::kEd25519SignatureSize) {
        spdlog::warn("[{}] certificate has invalid signature size", name());
        return false;
    }
    crypto::Ed25519Signature sig{};
    std::memcpy(sig.data(), sig_bytes.data(), crypto::kEd25519SignatureSize);

    if (!crypto_.ed25519_verify(root_pubkey_, canonical_bytes, sig)) {
        spdlog::warn("[{}] certificate signature verification failed for {}", name(), cert.server_id);
        return false;
    }

    return true;
}

bool GossipService::is_revoked(const std::string& server_pubkey) const {
    return revoked_pubkeys_.count(server_pubkey) != 0;
}

// ---------------------------------------------------------------------------
void GossipService::save_revoked_servers() const {
    json arr = json::array();
    // The set's iteration order is unspecified; sort so the persisted list
    // is deterministic across runs.
    std::vector<std::string> sorted(revoked_pubkeys_.begin(), revoked_pubkeys_.end());
    std::sort(sorted.begin(), sorted.end());
    for (const auto& pk : sorted) arr.push_back(pk);

    storage::SignedEnvelope env;
    env.type = "revocation_list";
    env.data = arr.dump();
    env.timestamp = static_cast<uint64_t>(chrono::duration_cast<chrono::seconds>(
        chrono::system_clock::now().time_since_epoch()).count());
    (void)storage_.write_file("identity", "revoked_servers.json", env);
}

void GossipService::add_revoked_server(const std::string& server_pubkey) {
    const std::string pk = normalize_pubkey(server_pubkey);
    if (pk.empty() || is_revoked(pk)) return;  // idempotent
    revoked_pubkeys_.insert(pk);
    save_revoked_servers();
    spdlog::warn("[{}] revoked superseded server pubkey {}", name(), pk);
}

void GossipService::handle_misbehavior_proof(const asio::ip::udp::endpoint& sender,
                                             const uint8_t* /*payload*/,
                                             std::size_t /*payload_len*/) {
    // The sequence-based tree equivocation path is retired: transport
    // positions do not establish equivocation, and no ban is ever issued
    // from a received record. Wire value 0x15 remains reserved.
    spdlog::debug("[{}] misbehavior proof from {}:{} — the sequence-based tree "
                  "proof path is retired; not processed", name(),
                  sender.address().to_string(), sender.port());
}

bool GossipService::peer_certificate_is_root_signed(const std::string& pubkey) const {
    // Tier-2 transport membership gate -- NEVER fail-open: with no root pubkey
    // configured there is no anchor, so the answer is false. Requires a stored
    // certificate that (a) belongs to this pubkey, (b) is not revoked, and
    // (c) verifies against the configured root via verify_cert_core (real
    // issuer==root check + Ed25519 signature verify).
    std::lock_guard lock(peers_mutex_);
    return peer_certificate_is_root_signed_locked(pubkey);
}

bool GossipService::peer_certificate_is_root_signed_locked(const std::string& pubkey) const {
    // Callers already hold peers_mutex_.
    if (!has_root_pubkey_) return false;
    if (pubkey.empty() || is_revoked(pubkey)) return false;

    std::string cert_json;
    {
        auto it = std::find_if(peers_.begin(), peers_.end(),
            [&](const GossipPeer& p) { return p.pubkey == pubkey; });
        if (it == peers_.end() || it->certificate_json.empty()) return false;
        cert_json = it->certificate_json;
    }

    try {
        auto cert = json::parse(cert_json).get<ServerCertificate>();
        if (cert.server_pubkey != pubkey) return false;
        return verify_cert_core(cert);   // root-anchored; no fail-open
    } catch (...) {
        return false;
    }
}

std::string GossipService::certified_server_id(const std::string& pubkey) const {
    std::lock_guard lock(peers_mutex_);
    if (!has_root_pubkey_ || pubkey.empty() || is_revoked(pubkey)) return {};
    const auto it = std::find_if(peers_.begin(), peers_.end(),
        [&](const GossipPeer& p) { return p.pubkey == pubkey; });
    if (it == peers_.end() || it->certificate_json.empty()) return {};
    try {
        auto cert = json::parse(it->certificate_json).get<ServerCertificate>();
        if (cert.server_pubkey != pubkey || !verify_cert_core(cert)) return {};
        return cert.server_id;
    } catch (...) {
        return {};
    }
}

void GossipService::handle_server_hello(const asio::ip::udp::endpoint& sender,
                                          const uint8_t* payload,
                                          std::size_t payload_len,
                                          const std::string& signer_pubkey) {
    try {
        auto j = json::parse(std::string_view{
            reinterpret_cast<const char*>(payload), payload_len});

        ServerCertificate cert = j.get<ServerCertificate>();

        if (!verify_server_certificate(cert)) {
            spdlog::warn("[{}] rejected ServerHello from {}:{} — invalid certificate",
                          name(), sender.address().to_string(), sender.port());
            return;
        }

        // Proof of possession: the certificate is public, so a valid root
        // signature alone does not prove the presenter holds cert.server_pubkey's
        // private key. The packet signer is cryptographically authenticated
        // (verify_packet_signature in handle_receive), so require it to match the
        // cert identity before we bind that identity to this endpoint — otherwise
        // anyone replaying a public cert could hijack a peer's endpoint mapping.
        if (cert.server_pubkey != signer_pubkey) {
            spdlog::warn("[{}] rejected ServerHello from {}:{} — cert pubkey does not "
                          "match packet signer (proof-of-possession failed)",
                          name(), sender.address().to_string(), sender.port());
            return;
        }

        // Add or update peer with verified certificate
        auto pk = cert.server_pubkey;
        auto ep = sender.address().to_string() + ":" + std::to_string(sender.port());

        // Never peer with ourselves. A lone/genesis server can discover its own
        // tier/region DNS record and seed itself; when our own ServerHello hairpins
        // back (or peer-exchange echoes us), drop the self-referential entry and stop.
        if (pk == crypto::to_base64(keypair_.public_key)) {
            std::lock_guard lock(peers_mutex_);
            auto before = peers_.size();
            peers_.erase(std::remove_if(peers_.begin(), peers_.end(),
                [&](const GossipPeer& p) { return p.endpoint == ep || p.pubkey == pk; }),
                peers_.end());
            if (peers_.size() != before) {
                spdlog::info("[{}] dropped self-referential peer at {} (own identity)",
                              name(), ep);
            } else {
                spdlog::debug("[{}] ignored ServerHello from self ({})", name(), ep);
            }
            return;
        }

        {
            std::lock_guard lock(peers_mutex_);
            auto it = std::find_if(peers_.begin(), peers_.end(),
                [&](const GossipPeer& p) { return p.pubkey == pk; });
            if (it == peers_.end()) {
                // A seed peer is added by endpoint with an empty pubkey. Upgrade
                // it in place on first hello — appending a second entry would
                // leave a certless duplicate that the re-introduce loop hellos
                // at every tick, forever.
                it = std::find_if(peers_.begin(), peers_.end(),
                    [&](const GossipPeer& p) { return p.pubkey.empty() && p.endpoint == ep; });
                if (it != peers_.end()) it->pubkey = pk;
            }

            const auto advertised = j.value("advertised_endpoint", std::string{});
            // Cross-check the advertised endpoint against the UDP source we
            // actually observed. Only a match is "source-confirmed" and safe to
            // relay to third parties / seed; an unconfirmed advertisement is
            // attacker-controlled (it is not covered by the signed certificate).
            const bool advertised_confirmed = !advertised.empty() && advertised == ep;
            if (it != peers_.end()) {
                it->certificate_json = j.dump();
                it->region = j.value("region", "");
                if (!advertised.empty()) {
                    // Tracked #6: an authenticated direct hello (PoP enforced
                    // above) refreshes a stale stored endpoint — otherwise a
                    // bad advertisement persists forever. Relayed data never
                    // reaches here: peer exchange only adds unknown peers.
                    if (it->endpoint != advertised) {
                        spdlog::info("[{}] peer {} endpoint refreshed by "
                                     "authenticated hello: {} -> {}",
                                     name(), cert.server_id, it->endpoint, advertised);
                        it->endpoint = advertised;
                    }
                    it->advertised_endpoint  = advertised;
                    it->advertised_confirmed = advertised_confirmed;
                }
                it->last_seen = static_cast<uint64_t>(
                    chrono::system_clock::to_time_t(chrono::system_clock::now()));
            } else {
                GossipPeer peer;
                peer.pubkey             = pk;
                peer.endpoint           = ep;
                peer.advertised_endpoint = advertised;
                peer.advertised_confirmed = advertised_confirmed;
                peer.region             = j.value("region", "");
                peer.http_port          = 9100; // will be updated via peer exchange
                peer.last_seen          = static_cast<uint64_t>(
                    chrono::system_clock::to_time_t(chrono::system_clock::now()));
                peer.reputation         = 1.0f;
                peer.certificate_json   = j.dump();
                peers_.push_back(std::move(peer));
            }

            // Heal duplicates persisted before this fix: once this endpoint has
            // an identified entry, any certless twin is redundant.
            std::erase_if(peers_, [&](const GossipPeer& p) {
                return p.pubkey.empty() && p.endpoint == ep;
            });
        }

        spdlog::info("[{}] accepted ServerHello from {} ({})",
                      name(), cert.server_id, ep);

        // Tell this peer our backbone address and mesh key directly, so a
        // restarted or late-joining server can add us to the backbone.
        announce_backbone_claim(sender);

        // The first accepted handshake is the point where peer state exchange
        // begins: from here on, this node's slot table is no longer trusted
        // over the mesh's, so deferred NS slot claims may proceed.
        {
            std::lock_guard lock(mesh_state_mutex_);
            if (!ns_state_synced_) {
                ns_state_synced_ = true;
                spdlog::info("[{}] NS slot state sync gate opened (first accepted ServerHello)",
                             name());
            }
        }

        // Respond with our own certificate.
        if (our_certificate_ && !j.value("is_response", false)) {
            json response = *our_certificate_;
            response["is_response"] = true;
            if (!our_advertised_endpoint_.empty())
                response["advertised_endpoint"] = our_advertised_endpoint_;
            auto payload_str = response.dump();
            std::vector<uint8_t> payload_bytes(payload_str.begin(), payload_str.end());
            send_packet(sender, GossipMsgType::ServerHello, payload_bytes);
        }

        // The certificate verified and the packet signer proved possession of
        // pk. Report the contact; the security layer decides what follows.
        if (peer_certified_cb_) {
            auto pk_bytes = crypto::from_base64(pk);
            if (pk_bytes.size() == crypto::kEd25519PublicKeySize) {
                security::NodeId peer_id{};
                std::memcpy(peer_id.bytes.data(), pk_bytes.data(), pk_bytes.size());
                peer_certified_cb_(peer_id);
            }
        }
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse ServerHello from {}:{}: {}",
                      name(), sender.address().to_string(), sender.port(), e.what());
    }
}


// ---------------------------------------------------------------------------
// Service wiring
// ---------------------------------------------------------------------------

void GossipService::set_preferred_ns_slot(uint8_t slot) {
    std::lock_guard lock(mesh_state_mutex_);
    preferred_ns_slot_ = slot > 9 ? 0 : slot;
}

void GossipService::set_ipam(ipam::IPAMService* ipam) {
    ipam_ = ipam;
}

void GossipService::set_boringtun(boringtun::BoringtunService* dataplane) {
    boringtun_ = dataplane;
}

void GossipService::try_add_backbone_mesh_peer(const GossipPeer& peer) {
    if (!boringtun_ || peer.mesh_pubkey.empty() || peer.backbone_ip.empty()) return;

    // Build the backbone endpoint from the peer's public address and mesh UDP port.
    std::string mesh_endpoint;
    auto colon = peer.endpoint.rfind(':');
    if (colon != std::string::npos) {
        // Extract the IP from the gossip endpoint "ip:9102" and use port 51940
        mesh_endpoint = peer.endpoint.substr(0, colon) + ":51940";
    }

    const std::string key = peer.mesh_pubkey + "|" + peer.backbone_ip;
    {
        std::lock_guard lock(peers_mutex_);
        if (backbone_peers_added_.count(key)) return;
    }
    if (boringtun_->add_peer(peer.mesh_pubkey, peer.backbone_ip + "/32", mesh_endpoint)) {
        {
            std::lock_guard lock(peers_mutex_);
            backbone_peers_added_.insert(key);
        }
        spdlog::info("[{}] added backbone mesh peer {} ({}) endpoint={}",
                      name(), peer.backbone_ip, peer.pubkey.substr(0, 12), mesh_endpoint);
    }
}

void GossipService::set_our_backbone_claim(const std::string& server_node_id,
                                           const std::string& backbone_ip) {
    {
        std::lock_guard lock(mesh_state_mutex_);
        our_backbone_node_id_ = server_node_id;
        our_backbone_ip_      = backbone_ip;
        // Fixed for the process lifetime, so every re-announcement is the same
        // delta and receivers deduplicate it.
        our_backbone_claim_ts_ = static_cast<uint64_t>(
            chrono::system_clock::to_time_t(chrono::system_clock::now()));
    }
    start_backbone_transport();
}

std::string GossipService::our_backbone_ip() const {
    std::lock_guard lock(mesh_state_mutex_);
    return our_backbone_ip_;
}

void GossipService::set_our_mesh_pubkey(const std::string& pubkey) {
    std::lock_guard lock(mesh_state_mutex_);
    our_mesh_pubkey_ = pubkey;
}

void GossipService::set_virtual_net(network::VirtualNetService* vnet) {
    vnet_ = vnet;
    start_backbone_transport();
}

void GossipService::start_backbone_transport() {
    std::string ip;
    {
        std::lock_guard lock(mesh_state_mutex_);
        ip = our_backbone_ip_;
    }
    if (!vnet_ || ip.empty() || backbone_bound_.load()) return;
    // The socket's bound port, which differs from port_ when port_ is 0.
    asio::error_code ec;
    const uint16_t port = socket_.local_endpoint(ec).port();
    if (ec || port == 0) return;

    // Runs on the netstack thread: copy the datagram and hand it to the io
    // thread, where every gossip handler runs.
    auto alive = backbone_alive_;
    auto executor = socket_.get_executor();
    const bool bound = vnet_->bind_udp(
        ip, port,
        [this, alive, executor](uint32_t src_ip, uint16_t src_port,
                                std::span<const uint8_t> data) {
            auto bytes = std::make_shared<std::vector<uint8_t>>(data.begin(), data.end());
            const asio::ip::udp::endpoint from{asio::ip::address_v4(src_ip), src_port};
            asio::post(executor, [this, alive, bytes, from] {
                if (!alive->load()) return;
                process_datagram(bytes->data(), bytes->size(), from, Via::Backbone);
            });
        });
    if (bound) {
        backbone_bound_.store(true);
        spdlog::info("[{}] backbone transport on virtual {}:{}", name(), ip, port);
    }
}

void GossipService::announce_backbone_claim(
    const std::optional<asio::ip::udp::endpoint>& target) {
    ipam::BackboneAllocationDelta delta;
    std::string mesh_pubkey;
    {
        std::lock_guard lock(mesh_state_mutex_);
        if (our_backbone_ip_.empty() || our_backbone_node_id_.empty()) return;
        delta.delta_id       = "backbone:" + our_backbone_node_id_ + ":" + our_backbone_ip_ +
                               ":" + std::to_string(our_backbone_claim_ts_);
        delta.server_node_id = our_backbone_node_id_;
        delta.backbone_ip    = our_backbone_ip_ + "/32";
        delta.timestamp      = our_backbone_claim_ts_;
        mesh_pubkey          = our_mesh_pubkey_;
    }
    delta.operation     = "allocate";
    // The claim names the key that signs it, which the self-claim rule in
    // handle_backbone_ipam_sync requires.
    delta.server_pubkey = crypto::to_base64(keypair_.public_key);
    delta.signer_pubkey = delta.server_pubkey;
    const std::string canonical = ipam_delta_canonical(delta);
    delta.signature = crypto::to_base64(crypto_.ed25519_sign(
        keypair_.private_key,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()),
                                 canonical.size())));

    json j;
    j["delta_id"]       = delta.delta_id;
    j["operation"]      = delta.operation;
    j["server_node_id"] = delta.server_node_id;
    j["server_pubkey"]  = delta.server_pubkey;
    j["backbone_ip"]    = delta.backbone_ip;
    j["timestamp"]      = delta.timestamp;
    j["signer_pubkey"]  = delta.signer_pubkey;
    j["signature"]      = delta.signature;
    // Outside the signed preimage: receivers trust it only when the packet
    // signer is the claim's subject, i.e. on this direct send.
    if (!mesh_pubkey.empty()) j["mesh_pubkey"] = mesh_pubkey;
    const auto packed = json::to_msgpack(j);
    const std::vector<uint8_t> payload(packed.begin(), packed.end());

    if (target) {
        send_packet(*target, GossipMsgType::BackboneIpamSync, payload);
        return;
    }
    std::vector<asio::ip::udp::endpoint> targets;
    {
        std::lock_guard lock(peers_mutex_);
        for (const auto& p : peers_) {
            if (p.certificate_json.empty()) continue;
            if (auto ep = parse_endpoint(p.endpoint)) targets.push_back(*ep);
        }
    }
    for (const auto& ep : targets) send_packet(ep, GossipMsgType::BackboneIpamSync, payload);
}

namespace {

// The origin-signed preimage of each delta family: data fields only, sorted
// keys, signer and signature excluded — the shape ACL and the NS claims
// already use.
std::string dns_delta_canonical(const DnsRecordDelta& d) {
    json j;
    j["delta_id"]    = d.delta_id;
    j["fqdn"]        = d.fqdn;
    j["operation"]   = d.operation;
    j["record_type"] = d.record_type;
    j["timestamp"]   = d.timestamp;
    j["ttl"]         = d.ttl;
    j["value"]       = d.value;
    return j.dump();
}

// The sequenced preimage: the same fields plus origin_seq. A distinct key set,
// so a signature over one form never verifies as the other.
std::string dns_delta_seq_canonical(const DnsRecordDelta& d) {
    json j = json::parse(dns_delta_canonical(d));
    j["origin_seq"] = d.origin_seq;
    return j.dump();
}

DnsRecordDelta dns_delta_from_wire(const json& j) {
    DnsRecordDelta d;
    d.delta_id      = j.value("delta_id", "");
    d.operation     = j.value("operation", "");
    d.fqdn          = j.value("fqdn", "");
    d.record_type   = j.value("record_type", "");
    d.value         = j.value("value", "");
    d.ttl           = j.value("ttl", uint32_t{60});
    d.timestamp     = j.value("timestamp", uint64_t{0});
    d.signer_pubkey = j.value("signer_pubkey", "");
    d.signature     = j.value("signature", "");
    d.origin_seq    = j.value("origin_seq", uint64_t{0});
    d.seq_signature = j.value("seq_signature", "");
    return d;
}

json dns_delta_wire(const DnsRecordDelta& d) {
    json j;
    j["delta_id"]      = d.delta_id;
    j["operation"]     = d.operation;
    j["fqdn"]          = d.fqdn;
    j["record_type"]   = d.record_type;
    j["value"]         = d.value;
    j["ttl"]           = d.ttl;
    j["timestamp"]     = d.timestamp;
    j["signer_pubkey"] = d.signer_pubkey;
    j["signature"]     = d.signature;
    if (d.origin_seq != 0) {
        j["origin_seq"]    = d.origin_seq;
        j["seq_signature"] = d.seq_signature;
    }
    return j;
}

std::string ipam_delta_canonical(const ipam::BackboneAllocationDelta& d) {
    json j;
    j["backbone_ip"]    = d.backbone_ip;
    j["delta_id"]       = d.delta_id;
    j["operation"]      = d.operation;
    j["server_node_id"] = d.server_node_id;
    j["server_pubkey"]  = d.server_pubkey;
    j["timestamp"]      = d.timestamp;
    return j.dump();
}

}  // namespace

void GossipService::adopt_relayed_certificate(const std::string& pubkey_b64,
                                              const std::string& certificate_json) {
    if (pubkey_b64.empty() || certificate_json.empty()) {
        return;
    }
    {
        std::lock_guard lock(peers_mutex_);
        const auto it = std::find_if(peers_.begin(), peers_.end(),
                                     [&](const GossipPeer& p) { return p.pubkey == pubkey_b64; });
        if (it == peers_.end() || !it->certificate_json.empty()) {
            return;  // Unknown peer, or a certificate is already held.
        }
    }
    try {
        const ServerCertificate cert = json::parse(certificate_json).get<ServerCertificate>();
        if (cert.server_pubkey != pubkey_b64 || !verify_cert_core(cert)) {
            return;
        }
    } catch (...) {
        return;
    }
    bool stored = false;
    {
        std::lock_guard lock(peers_mutex_);
        const auto it = std::find_if(peers_.begin(), peers_.end(), [&](const GossipPeer& p) {
            return p.pubkey == pubkey_b64;
        });
        if (it != peers_.end() && it->certificate_json.empty()) {
            it->certificate_json = certificate_json;
            stored = true;
        }
    }
    // Outside the lock: save_peers takes peers_mutex_ itself.
    if (stored) {
        save_peers();
    }
}

bool GossipService::delta_origin_verified(const std::string& canonical,
                                          const std::string& signer_pubkey_b64,
                                          const std::string& signature_b64) const {
    // The packet signature named the FORWARDER; this names the AUTHOR. A
    // delta applies only when the author signed exactly these fields AND the
    // root enrolled the author — a self-minted key authors nothing the mesh
    // accepts, no matter who relays it.
    return author_signature_valid(canonical, signer_pubkey_b64, signature_b64) &&
           peer_certificate_is_root_signed(signer_pubkey_b64);
}

bool GossipService::author_signature_valid(const std::string& canonical,
                                           const std::string& signer_pubkey_b64,
                                           const std::string& signature_b64) const {
    if (signer_pubkey_b64.empty() || signature_b64.empty()) {
        return false;
    }
    try {
        const auto pk  = crypto::from_base64(signer_pubkey_b64);
        const auto sig = crypto::from_base64(signature_b64);
        if (pk.size() != crypto::kEd25519PublicKeySize ||
            sig.size() != crypto::kEd25519SignatureSize) {
            return false;
        }
        crypto::Ed25519PublicKey pubkey{};
        crypto::Ed25519Signature signature{};
        std::memcpy(pubkey.data(), pk.data(), pk.size());
        std::memcpy(signature.data(), sig.data(), sig.size());
        if (!crypto_.ed25519_verify(
                pubkey,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()),
                                         canonical.size()),
                signature)) {
            return false;
        }
    } catch (...) {
        return false;
    }
    return true;
}

void GossipService::broadcast_backbone_ipam_delta(const ipam::BackboneAllocationDelta& delta) {
    // The origin signs what it asserts; forwarding never re-signs. A server
    // may only assert its own allocation, so the signer IS the subject.
    ipam::BackboneAllocationDelta signed_delta = delta;
    signed_delta.signer_pubkey = crypto::to_base64(keypair_.public_key);
    const std::string canonical = ipam_delta_canonical(signed_delta);
    const auto sig = crypto_.ed25519_sign(
        keypair_.private_key,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()),
                                 canonical.size()));
    signed_delta.signature = crypto::to_base64(sig);

    json j;
    j["delta_id"]        = signed_delta.delta_id;
    j["operation"]       = signed_delta.operation;
    j["server_node_id"]  = signed_delta.server_node_id;
    j["server_pubkey"]   = signed_delta.server_pubkey;
    j["backbone_ip"]     = signed_delta.backbone_ip;
    j["timestamp"]       = signed_delta.timestamp;
    j["signer_pubkey"]   = signed_delta.signer_pubkey;
    j["signature"]       = signed_delta.signature;

    auto packed = json::to_msgpack(j);
    std::vector<uint8_t> payload(packed.begin(), packed.end());

    std::lock_guard lock(peers_mutex_);
    for (const auto& peer : peers_) {
        auto ep = parse_endpoint(peer.endpoint);
        if (ep) {
            send_packet(*ep, GossipMsgType::BackboneIpamSync, payload);
        }
    }
}

void GossipService::handle_backbone_ipam_sync(
    const asio::ip::udp::endpoint& sender,
    const std::string& sender_pubkey,
    const uint8_t* payload, std::size_t payload_len) {
    if (!ipam_) return;

    // Cert-gated ingress; rule in handle_delta_response.
    if (!peer_certificate_is_root_signed(sender_pubkey)) {
        spdlog::warn("[{}] DENIED backbone IPAM delta from {}:{} — sender is not a "
                      "cert-verified enrolled peer", name(),
                      sender.address().to_string(), sender.port());
        return;
    }

    try {
        auto j = json::from_msgpack(payload, payload + payload_len);

        ipam::BackboneAllocationDelta delta;
        delta.delta_id       = j.value("delta_id", "");
        delta.operation      = j.value("operation", "");
        delta.server_node_id = j.value("server_node_id", "");
        delta.server_pubkey  = j.value("server_pubkey", "");
        delta.backbone_ip    = j.value("backbone_ip", "");
        delta.timestamp      = j.value("timestamp", uint64_t{0});
        delta.signer_pubkey  = j.value("signer_pubkey", "");
        delta.signature      = j.value("signature", "");

        if (delta.delta_id.empty() || delta.server_node_id.empty()) {
            return;
        }

        // A backbone claim is a statement about the claimant's OWN address:
        // the author must be the named server, must have signed these exact
        // fields, and must be root-enrolled. Third parties evict nobody.
        if (delta.signer_pubkey != delta.server_pubkey ||
            !delta_origin_verified(ipam_delta_canonical(delta), delta.signer_pubkey,
                                   delta.signature)) {
            spdlog::warn("[{}] DENIED backbone IPAM delta from {}:{} — origin is not "
                          "the certified subject of its own claim", name(),
                          sender.address().to_string(), sender.port());
            return;
        }

        if (ipam_->apply_remote_backbone_allocation(delta)) {
            // New allocation — forward to all peers except sender
            std::vector<uint8_t> fwd_payload(payload, payload + payload_len);
            std::lock_guard lock(peers_mutex_);
            for (const auto& peer : peers_) {
                auto ep = parse_endpoint(peer.endpoint);
                if (ep && *ep != sender) {
                    send_packet(*ep, GossipMsgType::BackboneIpamSync, fwd_payload);
                }
            }
        }

        if (delta.operation != "allocate") return;

        // The mesh key is outside the signed preimage, so it is taken only
        // from a direct claim: the packet signer is then the claim's subject.
        std::string mesh_pubkey;
        if (sender_pubkey == delta.server_pubkey) {
            const auto candidate = j.value("mesh_pubkey", std::string{});
            try {
                if (crypto::from_base64(candidate).size() == crypto::kX25519PublicKeySize) {
                    mesh_pubkey = candidate;
                }
            } catch (...) {}
        }

        // Record the address only when IPAM holds it for this server: a claim
        // that lost a conflict is still forwarded but must not route.
        const auto alloc = ipam_->get_allocation(delta.server_node_id);
        if (!alloc || !alloc->backbone || alloc->backbone->base_network != delta.backbone_ip) {
            return;
        }
        std::optional<GossipPeer> ready;
        {
            std::lock_guard lock(peers_mutex_);
            for (auto& peer : peers_) {
                if (peer.pubkey != delta.server_pubkey) continue;
                peer.backbone_ip = delta.backbone_ip;
                if (auto slash = peer.backbone_ip.find('/'); slash != std::string::npos) {
                    peer.backbone_ip = peer.backbone_ip.substr(0, slash);
                }
                if (!mesh_pubkey.empty()) peer.mesh_pubkey = mesh_pubkey;
                ready = peer;
                break;
            }
        }
        if (ready) try_add_backbone_mesh_peer(*ready);
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse backbone IPAM delta from {}:{}: {}",
                      name(), sender.address().to_string(), sender.port(), e.what());
    }
}

// ---------------------------------------------------------------------------
// Distributed ACL sync
// ---------------------------------------------------------------------------

void GossipService::set_acl(acl::ACLService* acl) {
    acl_ = acl;
}

void GossipService::broadcast_acl_delta(const acl::AclDelta& delta) {
    json j;
    j["delta_id"]    = delta.delta_id;
    j["operation"]   = delta.operation;
    j["user_id"]     = delta.user_id;
    j["resource"]    = delta.resource;
    j["permissions"] = delta.permissions;
    j["timestamp"]   = delta.timestamp;
    j["signer_pubkey"] = delta.signer_pubkey;
    j["signature"]   = delta.signature;

    auto packed = json::to_msgpack(j);
    std::vector<uint8_t> payload(packed.begin(), packed.end());

    std::lock_guard lock(peers_mutex_);
    for (const auto& peer : peers_) {
        auto ep = parse_endpoint(peer.endpoint);
        if (ep) {
            send_packet(*ep, GossipMsgType::AclDelta, payload);
        }
    }
}

void GossipService::handle_acl_delta(const asio::ip::udp::endpoint& sender,
                                      const std::string& sender_pubkey,
                                      const uint8_t* payload, std::size_t payload_len) {
    if (!acl_) return;

    // Cert-gated ingress; rule in handle_delta_response.
    if (!peer_certificate_is_root_signed(sender_pubkey)) {
        spdlog::warn("[{}] DENIED ACL delta from {}:{} — sender is not a "
                      "cert-verified enrolled peer", name(),
                      sender.address().to_string(), sender.port());
        return;
    }

    try {
        auto j = json::from_msgpack(payload, payload + payload_len);

        acl::AclDelta delta;
        delta.delta_id     = j.value("delta_id", "");
        delta.operation    = j.value("operation", "");
        delta.user_id      = j.value("user_id", "");
        delta.resource     = j.value("resource", "");
        delta.permissions  = j.value("permissions", uint32_t{0});
        delta.timestamp    = j.value("timestamp", uint64_t{0});
        delta.signer_pubkey = j.value("signer_pubkey", "");
        delta.signature    = j.value("signature", "");

        if (delta.delta_id.empty() || delta.user_id.empty()) {
            spdlog::warn("[{}] received invalid ACL delta from {}:{}",
                          name(), sender.address().to_string(), sender.port());
            return;
        }

        // The service verifies the signature against the named author below;
        // the author itself must also be a root-enrolled server. A key minted
        // for the occasion self-signs a valid delta and still writes nothing.
        if (!peer_certificate_is_root_signed(delta.signer_pubkey)) {
            spdlog::warn("[{}] DENIED ACL delta from {}:{} — the delta's author is "
                          "not a cert-verified enrolled peer", name(),
                          sender.address().to_string(), sender.port());
            return;
        }

        // apply_remote_delta verifies signature and deduplicates
        if (acl_->apply_remote_delta(delta)) {
            // New delta — forward to all peers except sender (epidemic spread)
            std::vector<uint8_t> fwd_payload(payload, payload + payload_len);
            std::lock_guard lock(peers_mutex_);
            for (const auto& peer : peers_) {
                auto ep = parse_endpoint(peer.endpoint);
                if (ep && *ep != sender) {
                    send_packet(*ep, GossipMsgType::AclDelta, fwd_payload);
                }
            }
        }
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse ACL delta from {}:{}: {}",
                      name(), sender.address().to_string(), sender.port(), e.what());
    }
}

// ---------------------------------------------------------------------------
// Distributed DNS record sync
// ---------------------------------------------------------------------------

void GossipService::set_dns(network::DnsService* dns) {
    dns_ = dns;
    load_dns_replica();
    register_known_ns_slots();
}

void GossipService::broadcast_dns_record_delta(const DnsRecordDelta& delta) {
    // The origin signs what it asserts; forwarding never re-signs.
    DnsRecordDelta signed_delta = delta;
    signed_delta.signer_pubkey = crypto::to_base64(keypair_.public_key);
    const auto sign = [&](const std::string& canonical) {
        return crypto::to_base64(crypto_.ed25519_sign(
            keypair_.private_key,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()),
                                     canonical.size())));
    };
    signed_delta.signature = sign(dns_delta_canonical(signed_delta));
    if (dns_replica_) {
        signed_delta.origin_seq    = dns_replica_->next_local_seq(unix_ms());
        signed_delta.seq_signature = sign(dns_delta_seq_canonical(signed_delta));
    }

    auto packed = json::to_msgpack(dns_delta_wire(signed_delta));
    std::vector<uint8_t> payload(packed.begin(), packed.end());

    // Our own changes enter the replica so Tier 1 peers can catch up on them.
    if (dns_replica_) {
        (void)dns_replica_->offer({dns_replica_key(signed_delta.record_type, signed_delta.fqdn),
                                   signed_delta.signer_pubkey, signed_delta.origin_seq,
                                   signed_delta.timestamp,
                                   signed_delta.operation == "remove", payload});
    }

    std::lock_guard lock(peers_mutex_);
    for (const auto& peer : peers_) {
        auto ep = parse_endpoint(peer.endpoint);
        if (ep) {
            send_packet(*ep, GossipMsgType::DnsRecordSync, payload);
        }
    }
}

void GossipService::handle_dns_record_sync(const asio::ip::udp::endpoint& sender,
                                             const std::string& sender_pubkey,
                                             const uint8_t* payload, std::size_t payload_len,
                                             Via via) {
    if (!dns_) return;

    // Cert-gated ingress; rule in handle_delta_response.
    if (!peer_certificate_is_root_signed(sender_pubkey)) {
        spdlog::warn("[{}] DENIED DNS record delta from {}:{} — sender is not a "
                      "cert-verified enrolled peer", name(),
                      sender.address().to_string(), sender.port());
        return;
    }

    try {
        const auto j = json::from_msgpack(payload, payload + payload_len);
        const DnsRecordDelta delta = dns_delta_from_wire(j);
        // Catch-up replays an entry the requester asked for; it is not news
        // to the rest of the mesh, so it is applied without forwarding.
        const bool catch_up = via == Via::Backbone && j.value("catch_up", false);

        if (delta.delta_id.empty() || delta.fqdn.empty()) {
            spdlog::warn("[{}] received invalid DNS record delta from {}:{}",
                          name(), sender.address().to_string(), sender.port());
            return;
        }

        if (const auto error = dns_delta_authorship_error(delta)) {
            spdlog::warn("[{}] DENIED DNS record delta from {}:{} — {}", name(),
                         sender.address().to_string(), sender.port(), *error);
            return;
        }

        // A Tier 1 server's zone changes only on Tier 1 authority: both the
        // server that delivered the record and the server that authored it
        // must be current Tier 1 members. One exception, as narrow as the
        // ownership rule: a per-server SEIP record that its certified owner
        // authored and delivered itself. The author's enrollment already
        // proves it owns that name (dns_delta_authorship_error), and tier
        // membership adds nothing to that proof. Without it a server that
        // rejoined as Tier 2 could never publish the ACME challenge for its
        // own certificate: the Tier 1 nameservers answered NXDOMAIN for it.
        const bool owner_direct =
            sender_pubkey == delta.signer_pubkey && dns_delta_names_author(delta);
        if (self_is_tier1() && !owner_direct &&
            (!is_tier1(sender_pubkey) || !is_tier1(delta.signer_pubkey))) {
            if (denial_log_allowed("dns-non-tier1:" + sender_pubkey,
                                   std::chrono::steady_clock::now())) {
                spdlog::warn("[{}] DENIED DNS record delta from {}:{} — Tier 1 accepts DNS "
                             "only from Tier 1 senders and authors", name(),
                             sender.address().to_string(), sender.port());
            }
            return;
        }

        if (!apply_dns_delta(delta) || catch_up) return;

        spdlog::debug("[{}] applied DNS delta {} {} {} from {}:{}",
                       name(), delta.operation, delta.record_type,
                       delta.fqdn, sender.address().to_string(), sender.port());

        // New delta — forward to all peers except sender (epidemic spread)
        std::vector<uint8_t> fwd_payload(payload, payload + payload_len);
        std::lock_guard lock(peers_mutex_);
        for (const auto& peer : peers_) {
            auto ep = parse_endpoint(peer.endpoint);
            if (ep && *ep != sender) {
                send_packet(*ep, GossipMsgType::DnsRecordSync, fwd_payload);
            }
        }
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse DNS record delta from {}:{}: {}",
                      name(), sender.address().to_string(), sender.port(), e.what());
    }
}

namespace {

// The owner test of a per-server SEIP record: `server_id` is one of the
// labels strictly before ".seip." in the lowercase name.
bool seip_owner_label(const std::string& fqdn_lower, const std::string& server_id) {
    const auto seip_pos = fqdn_lower.find(".seip.");
    if (seip_pos == std::string::npos || server_id.empty()) return false;
    const std::string prefix = fqdn_lower.substr(0, seip_pos);
    std::size_t start = 0;
    while (start < prefix.size()) {
        const auto dot = prefix.find('.', start);
        const std::size_t len = dot == std::string::npos ? prefix.size() - start : dot - start;
        if (prefix.compare(start, len, server_id) == 0) return true;
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    return false;
}

}  // namespace

bool GossipService::dns_delta_names_author(const DnsRecordDelta& delta) const {
    std::string fqdn_lower = delta.fqdn;
    std::transform(fqdn_lower.begin(), fqdn_lower.end(), fqdn_lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    // A tier1 label asserts membership; ownership of the id says nothing
    // about it, so it stays under the membership rules.
    if (fqdn_lower.find(".tier1.") != std::string::npos) return false;
    return seip_owner_label(fqdn_lower, certified_server_id(delta.signer_pubkey));
}

std::optional<std::string> GossipService::dns_delta_authorship_error(
    const DnsRecordDelta& delta) const {
    // Zone writes are authored, not relayed into existence: the origin
    // signed exactly these fields and is a root-enrolled server, or the
    // record does not change. A sequenced delta is verified over the
    // preimage that includes its sequence number, so no relay can move it
    // in the replica's order.
    const std::string& sig = delta.origin_seq != 0 ? delta.seq_signature : delta.signature;
    const std::string canonical = delta.origin_seq != 0 ? dns_delta_seq_canonical(delta)
                                                        : dns_delta_canonical(delta);
    // Our own deltas come back from peers and from disk. Our key is not in
    // the peer table, so its enrollment is our own root-verified certificate.
    const bool self_authored = delta.signer_pubkey == crypto::to_base64(keypair_.public_key);
    const bool self_enrolled = self_authored && own_certificate_valid();
    const bool origin_ok =
        self_authored
            ? self_enrolled && author_signature_valid(canonical, delta.signer_pubkey, sig)
            : delta_origin_verified(canonical, delta.signer_pubkey, sig);
    if (!origin_ok) return "origin signature or enrollment failed";

    // A tier1 label asserts finalized membership, not enrollment. Only a
    // CURRENT Tier 1 member may author one, judged against finalized mesh
    // state; with no membership source configured, nothing qualifies.
    std::string fqdn_lower = delta.fqdn;
    std::transform(fqdn_lower.begin(), fqdn_lower.end(), fqdn_lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (fqdn_lower.find(".tier1.") != std::string::npos &&
        (!tier1_membership_ || !tier1_membership_(delta.signer_pubkey))) {
        return "tier1-labelled record from an author that is not a current Tier 1 member";
    }

    // A per-server SEIP record is an ORDINARY resource owned by exactly
    // one server: the author owns it iff its certified server id appears
    // as one of the labels strictly before the "seip" label. Real names
    // embed that id at any depth — "<id>.<region>.seip.<base>",
    // "<id>.tier<N>.<region>.seip", "private.<id>...", "_config.<id>...",
    // "backend.<id>...", "_acme-challenge[.private].<id>..." — while a
    // record that names another id (or no id at all) stays foreign.
    if (const auto seip_pos = fqdn_lower.find(".seip.");
        seip_pos != std::string::npos) {
        const std::string own_id = self_authored ? our_certificate_->server_id
                                                 : certified_server_id(delta.signer_pubkey);
        if (!seip_owner_label(fqdn_lower, own_id)) {
            return "SEIP record '" + fqdn_lower + "': server id '" + own_id +
                   "' not found in the owner labels before .seip";
        }
    }
    return std::nullopt;
}

bool GossipService::apply_dns_delta(const DnsRecordDelta& delta) {
    network::DnsZoneRecord zone_rec;
    zone_rec.fqdn        = delta.fqdn;
    zone_rec.record_type = delta.record_type;
    zone_rec.value       = delta.value;
    zone_rec.ttl         = delta.ttl;
    zone_rec.timestamp   = delta.timestamp;

    // The replica orders sequenced deltas by (timestamp, origin_seq) and
    // remembers removals, so an older record cannot undo a newer change.
    const auto key = dns_replica_key(delta.record_type, delta.fqdn);
    if (dns_replica_ && dns_replica_->holds_newer(key, delta.timestamp, delta.origin_seq)) {
        return false;
    }

    // apply_remote_delta deduplicates; it applies timestamp ordering itself
    // only for unsequenced deltas, which the replica cannot order.
    const bool ordered = dns_replica_ != nullptr && delta.origin_seq != 0;
    if (!dns_->apply_remote_delta(delta.delta_id, delta.operation, zone_rec, ordered)) {
        return false;
    }
    if (dns_replica_) {
        const auto packed = json::to_msgpack(dns_delta_wire(delta));
        (void)dns_replica_->offer({key, delta.signer_pubkey, delta.origin_seq,
                                   delta.timestamp, delta.operation == "remove",
                                   std::vector<uint8_t>(packed.begin(), packed.end())});
    }
    return true;
}

void GossipService::save_dns_replica() {
    if (!dns_replica_) return;
    const auto version = dns_replica_->version();
    if (version == dns_replica_saved_version_) return;
    if (save_replica_file(*dns_replica_, "dns", "dns_replica")) {
        dns_replica_saved_version_ = version;
    } else {
        spdlog::warn("[{}] failed to save the DNS replica", name());
    }
}

bool GossipService::save_replica_file(const sync::OriginReplica& replica,
                                      const std::string& category, const std::string& type) {
    json entries = json::array();
    for (const auto& e : replica.snapshot()) {
        entries.push_back(crypto::to_base64(std::span<const uint8_t>(e.payload)));
    }
    storage::SignedEnvelope envelope;
    envelope.type = type;
    envelope.data = json{{"entries", std::move(entries)}}.dump();
    envelope.signer_pubkey = "ed25519:" + crypto::to_base64(keypair_.public_key);
    envelope.timestamp = static_cast<uint64_t>(
        chrono::system_clock::to_time_t(chrono::system_clock::now()));
    const std::vector<uint8_t> data_bytes(envelope.data.begin(), envelope.data.end());
    envelope.signature = crypto::to_base64(crypto_.ed25519_sign(keypair_.private_key, data_bytes));
    return storage_.write_file(category, "replica.json", envelope);
}

void GossipService::load_dns_replica() {
    if (!dns_ || !dns_replica_ || dns_replica_loaded_) return;
    dns_replica_loaded_ = true;
    const auto envelope = storage_.read_file("dns", "replica.json");
    if (!envelope) return;

    // Each entry is an origin-signed delta and is re-verified exactly as on
    // receipt, so the file's own signature is not what grants authority.
    std::size_t restored = 0, refused = 0;
    try {
        const auto j = json::parse(envelope->data);
        for (const auto& item : j.value("entries", json::array())) {
            if (!item.is_string()) { ++refused; continue; }
            const auto bytes = crypto::from_base64(item.get<std::string>());
            const DnsRecordDelta delta = dns_delta_from_wire(json::from_msgpack(bytes));
            if (delta.delta_id.empty() || delta.fqdn.empty() ||
                dns_delta_authorship_error(delta)) {
                ++refused;
                continue;
            }
            if (apply_dns_delta(delta)) ++restored;
        }
    } catch (const std::exception& e) {
        spdlog::warn("[{}] DNS replica file unreadable: {}", name(), e.what());
        return;
    }
    dns_replica_saved_version_ = dns_replica_->version();
    spdlog::info("[{}] restored {} DNS record(s) from disk ({} refused)", name(), restored,
                 refused);
}

// ---------------------------------------------------------------------------
// Catch-up sync over the backbone (Tier 1 to Tier 1)
// ---------------------------------------------------------------------------

bool GossipService::self_is_tier1() const {
    return tier1_membership_ && tier1_membership_(crypto::to_base64(keypair_.public_key));
}

bool GossipService::is_tier1(const std::string& pubkey_b64) const {
    return tier1_membership_ && tier1_membership_(pubkey_b64);
}

bool GossipService::backbone_sender_verified(const asio::ip::udp::endpoint& sender,
                                             const std::string& sender_pubkey, Via via,
                                             std::string_view what) {
    const char* reason = nullptr;
    if (via != Via::Backbone) {
        reason = "not received on the backbone";
    } else if (!peer_certificate_is_root_signed(sender_pubkey)) {
        reason = "sender is not a cert-verified enrolled peer";
    } else {
        // The dataplane only delivers a backbone IP's packets under that
        // peer's mesh key; requiring the signer's own backbone IP binds the
        // gossip identity to that path.
        const auto peer = find_peer_by_pubkey(sender_pubkey);
        if (!peer || peer->backbone_ip.empty() ||
            sender.address().to_string() != peer->backbone_ip) {
            reason = "source is not the sender's backbone address";
        }
    }
    if (!reason) return true;
    deny_sync(sender, sender_pubkey, what, reason);
    return false;
}

void GossipService::deny_sync(const asio::ip::udp::endpoint& sender,
                              const std::string& sender_pubkey, std::string_view what,
                              std::string_view reason) {
    if (denial_log_allowed("sync:" + std::string(what) + ":" + sender_pubkey,
                           std::chrono::steady_clock::now())) {
        spdlog::warn("[{}] DENIED {} from {}:{} — {}", name(), what,
                     sender.address().to_string(), sender.port(), reason);
    }
}

bool GossipService::backbone_path_ready_locked(const GossipPeer& p) const {
    if (p.certificate_json.empty() || p.backbone_ip.empty() || p.mesh_pubkey.empty()) return false;
    // With a dataplane attached, wait until it holds the peer; without one
    // (an in-process stack wired directly) the route exists already.
    return !boringtun_ || backbone_peers_added_.count(p.mesh_pubkey + "|" + p.backbone_ip) > 0;
}

bool GossipService::backbone_path_ready(const GossipPeer& p) const {
    std::lock_guard lock(peers_mutex_);
    return backbone_path_ready_locked(p);
}

std::vector<GossipPeer> GossipService::backbone_targets(bool tier1_only) const {
    std::vector<GossipPeer> candidates;
    {
        std::lock_guard lock(peers_mutex_);
        for (const auto& p : peers_) {
            if (backbone_path_ready_locked(p)) candidates.push_back(p);
        }
    }
    if (!tier1_only) return candidates;
    // The membership source reaches into the security layer, so it is
    // consulted outside peers_mutex_.
    std::vector<GossipPeer> out;
    for (auto& p : candidates) {
        if (is_tier1(p.pubkey)) out.push_back(std::move(p));
    }
    return out;
}

sync::OriginReplica* GossipService::replica_for_stream(std::string_view stream) const {
    if (stream == kDnsSyncStream) return dns_replica_.get();
    if (stream == kAccountSyncStream) return account_replica_.get();
    if (stream == kTreeSyncStream) return tree_replica_.get();
    if (stream == kLinkSyncStream) return link_replica_.get();
    return nullptr;
}

GossipMsgType GossipService::entry_type_for_stream(std::string_view stream) const {
    if (stream == kAccountSyncStream) return GossipMsgType::AccountEnvelopeSync;
    if (stream == kLinkSyncStream) return GossipMsgType::LinkTokenSync;
    return GossipMsgType::DnsRecordSync;
}

void GossipService::send_sync_digests() {
    if (!backbone_bound_.load()) return;
    // Tier 1 offers its state to every server; Tier 2 reports its state to
    // Tier 1 only, for status (Tier 1 never pulls from Tier 2).
    const bool self_tier1 = self_is_tier1();
    const auto targets = backbone_targets(!self_tier1);
    if (targets.empty()) return;
    // Link tokens move between Tier 1 servers only.
    std::vector<GossipPeer> tier1_targets;
    for (const auto& p : targets) {
        if (is_tier1(p.pubkey)) tier1_targets.push_back(p);
    }

    // Each page must fit one gossip packet in one virtual UDP datagram.
    const std::size_t budget = network::VirtualNetService::max_udp_payload() -
                               kGossipHeaderSize - kGossipSignatureSize;
    const uint64_t round = ++sync_digest_round_;
    for (const auto stream :
         {kDnsSyncStream, kAccountSyncStream, kTreeSyncStream, kLinkSyncStream}) {
        const auto* replica = replica_for_stream(stream);
        if (!replica) continue;
        const bool link = stream == kLinkSyncStream;
        if (link && !self_tier1) continue;
        const auto& stream_targets = link ? tier1_targets : targets;
        const auto pages = sync::encode_digest_pages(stream, replica->digest(), round, budget);
        if (pages.empty()) {
            spdlog::warn("[{}] {} digest does not fit {} pages; not sent", name(), stream,
                         sync::kMaxDigestPages);
            continue;
        }
        for (const auto& page : pages) {
            const auto packed = json::to_msgpack(page);
            const std::vector<uint8_t> payload(packed.begin(), packed.end());
            for (const auto& p : stream_targets) {
                (void)send_backbone_packet(p, GossipMsgType::SyncDigest, payload);
            }
        }
    }
}

void GossipService::handle_sync_digest(const asio::ip::udp::endpoint& sender,
                                       const std::string& sender_pubkey,
                                       const uint8_t* payload, std::size_t payload_len, Via via) {
    if (!backbone_sender_verified(sender, sender_pubkey, via, "SyncDigest")) return;
    const bool sender_tier1 = is_tier1(sender_pubkey);
    if (!sender_tier1 && !self_is_tier1()) {
        deny_sync(sender, sender_pubkey, "SyncDigest", "digests flow from or to Tier 1 only");
        return;
    }
    try {
        const auto page = sync::decode_digest_page(json::from_msgpack(payload, payload + payload_len));
        if (!page) {
            spdlog::warn("[{}] malformed SyncDigest from {}", name(), sender.address().to_string());
            return;
        }
        auto* replica = replica_for_stream(page->stream);
        if (!replica) return;
        // Link tokens move between Tier 1 servers only.
        if (page->stream == kLinkSyncStream && (!sender_tier1 || !self_is_tier1())) return;

        if (replica->record_peer_digest_page(sender_pubkey, *page, unix_ms())) {
            const auto status = replica->peer_status()[sender_pubkey];
            const char* role = sender_tier1 ? "Tier 1" : "Tier 2";
            if (status.in_sync) {
                spdlog::info("[{}] {} in sync with {} peer {}", name(), page->stream, role,
                             sender_pubkey.substr(0, 12));
            } else {
                spdlog::info("[{}] {} out of sync with {} peer {}: we lack {} origin(s), "
                             "peer lacks {}", name(), page->stream, role,
                             sender_pubkey.substr(0, 12), status.origins_we_lack,
                             status.origins_peer_lacks);
            }
        }

        // Records are pulled only from Tier 1. A Tier 2 digest is status.
        if (!sender_tier1) return;
        if (page->stream == kTreeSyncStream) {
            // One origin, so one page. A member without a block reports 0.
            const auto tree = page->origins.find(std::string(kTreeSyncOrigin));
            std::set<std::string> members;
            for (const auto& p : backbone_targets(true)) members.insert(p.pubkey);
            {
                std::lock_guard lock(tree_pump_mutex_);
                tree_pump_.keep_peers(members);
                tree_pump_.note_peer(sender_pubkey,
                                     tree != page->origins.end() ? tree->second.max_seq : 0);
            }
            arm_tree_pump();
            return;
        }
        const auto requests = replica->plan_catch_up(page->origins);
        const auto peer = find_peer_by_pubkey(sender_pubkey);
        if (requests.empty() || !peer) return;
        const auto req = json::to_msgpack(sync::encode_catch_up(page->stream, requests));
        (void)send_backbone_packet(*peer, GossipMsgType::SyncRequest,
                                   std::vector<uint8_t>(req.begin(), req.end()));
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse SyncDigest from {}: {}", name(),
                     sender.address().to_string(), e.what());
    }
}

void GossipService::handle_sync_request(const asio::ip::udp::endpoint& sender,
                                        const std::string& sender_pubkey,
                                        const uint8_t* payload, std::size_t payload_len, Via via) {
    if (!backbone_sender_verified(sender, sender_pubkey, via, "SyncRequest")) return;
    // Any certified server may catch up, but only from Tier 1.
    if (!self_is_tier1()) {
        deny_sync(sender, sender_pubkey, "SyncRequest", "only Tier 1 serves catch-up");
        return;
    }

    try {
        const auto decoded = sync::decode_catch_up(json::from_msgpack(payload, payload + payload_len));
        if (!decoded) {
            spdlog::warn("[{}] malformed SyncRequest from {}", name(), sender.address().to_string());
            return;
        }
        const auto& stream = decoded->first;
        const auto* replica = replica_for_stream(stream);
        if (!replica) return;
        if (stream == kLinkSyncStream && !is_tier1(sender_pubkey)) {
            deny_sync(sender, sender_pubkey, "SyncRequest",
                      "link tokens are served to Tier 1 only");
            return;
        }

        if (stream == kTreeSyncStream && !is_tier1(sender_pubkey) &&
            !(tree_candidate_ && tree_candidate_(sender_pubkey))) {
            deny_sync(sender, sender_pubkey, "SyncRequest",
                      "the tree is served to Tier 1 and to the servers a plan seats next");
            return;
        }

        const auto now = std::chrono::steady_clock::now();
        const auto rate_key = stream + "|" + sender_pubkey;
        const std::chrono::steady_clock::duration min_interval =
            stream == kTreeSyncStream
                ? std::chrono::steady_clock::duration(kTreeRequestMinInterval)
                : std::chrono::steady_clock::duration(kSyncRequestMinInterval);
        if (auto it = sync_request_served_.find(rate_key);
            it != sync_request_served_.end() && now - it->second < min_interval) {
            return;
        }
        const auto peer = find_peer_by_pubkey(sender_pubkey);
        if (!peer) return;
        sync_request_served_[rate_key] = now;
        if (stream == kTreeSyncStream) {
            for (const auto& req : decoded->second) {
                if (req.origin == kTreeSyncOrigin) serve_tree_entries(*peer, req.since);
            }
            return;
        }
        const auto entry_type = entry_type_for_stream(stream);

        // Entries are replayed with their origin signatures intact; the
        // receiver verifies each exactly as a live update.
        std::size_t sent = 0;
        for (const auto& req : decoded->second) {
            if (sent >= kSyncMaxEntriesPerRequest) break;
            for (const auto& e : replica->entries_since(req.origin, req.since,
                                                        kSyncMaxEntriesPerRequest - sent)) {
                auto j = json::from_msgpack(e.payload);
                j["catch_up"] = true;
                const auto bytes = json::to_msgpack(j);
                (void)send_backbone_packet(*peer, entry_type,
                                           std::vector<uint8_t>(bytes.begin(), bytes.end()));
                ++sent;
            }
        }
        spdlog::debug("[{}] served {} {} catch-up entr{} to {}", name(), sent, stream,
                      sent == 1 ? "y" : "ies", sender_pubkey.substr(0, 12));
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse SyncRequest from {}: {}", name(),
                     sender.address().to_string(), e.what());
    }
}

// ---------------------------------------------------------------------------
// Account envelope replication (backbone only)
// ---------------------------------------------------------------------------

namespace {

constexpr std::size_t kMaxEnvelopeIdBytes  = 128;   // group id, principals, origin key
constexpr std::size_t kMaxEnvelopeKeyBytes = kMaxAccountEnvelopeFieldBytes;
constexpr std::size_t kMaxSignatureBytes   = 128;

json account_envelope_fields(const AccountEnvelopeRecord& r) {
    return json{{"group_id", r.group_id},
                {"recipient_pubkey", r.recipient_pubkey},
                {"key_id", r.key_id},
                {"ephemeral_pubkey", r.ephemeral_pubkey},
                {"wrapped_key", r.wrapped_key},
                {"created_by", r.created_by},
                {"timestamp", r.timestamp},
                {"origin_pubkey", r.origin_pubkey},
                {"origin_seq", r.origin_seq}};
}

// The type label separates this signature domain from every other record
// the gossip key signs.
std::string account_envelope_canonical(const AccountEnvelopeRecord& r) {
    auto j = account_envelope_fields(r);
    j["type"] = "nexus.account_envelope.v1";
    return j.dump();
}

json account_envelope_wire(const AccountEnvelopeRecord& r) {
    auto j = account_envelope_fields(r);
    j["signature"] = r.signature;
    return j;
}

std::optional<AccountEnvelopeRecord> account_envelope_from_wire(const json& j) {
    if (!j.is_object()) return std::nullopt;
    const auto text = [&](const char* k, std::string& out, std::size_t max, bool required) {
        const auto it = j.find(k);
        if (it == j.end() || !it->is_string()) return false;
        out = it->get<std::string>();
        return out.size() <= max && (!required || !out.empty());
    };
    const auto positive = [&](const char* k, uint64_t& out) {
        const auto it = j.find(k);
        if (it == j.end()) return false;
        if (it->is_number_unsigned()) {
            out = it->get<uint64_t>();
        } else if (it->is_number_integer() && it->get<int64_t>() > 0) {
            out = static_cast<uint64_t>(it->get<int64_t>());
        } else {
            return false;
        }
        return out != 0;
    };
    AccountEnvelopeRecord r;
    if (!text("group_id", r.group_id, kMaxEnvelopeIdBytes, true) ||
        !text("recipient_pubkey", r.recipient_pubkey, kMaxEnvelopeIdBytes, true) ||
        !text("key_id", r.key_id, kMaxEnvelopeKeyBytes, false) ||
        !text("ephemeral_pubkey", r.ephemeral_pubkey, kMaxEnvelopeKeyBytes, false) ||
        !text("wrapped_key", r.wrapped_key, kMaxEnvelopeKeyBytes, true) ||
        !text("created_by", r.created_by, kMaxEnvelopeIdBytes, true) ||
        !text("origin_pubkey", r.origin_pubkey, kMaxEnvelopeIdBytes, true) ||
        !text("signature", r.signature, kMaxSignatureBytes, true) ||
        !positive("timestamp", r.timestamp) || !positive("origin_seq", r.origin_seq)) {
        return std::nullopt;
    }
    return r;
}

// One replica entry per (group, recipient device): a newer envelope for the
// same device replaces the older one, as on disk.
std::string account_envelope_key(const AccountEnvelopeRecord& r) {
    return "keyenv:" + r.group_id + ":" + r.recipient_pubkey;
}

}  // namespace

void GossipService::set_account_envelope_sink(
    std::function<bool(const AccountEnvelopeRecord&)> sink) {
    account_envelope_sink_ = std::move(sink);
    load_account_replica();
}

void GossipService::broadcast_account_envelope(AccountEnvelopeRecord record) {
    if (!account_replica_) return;
    // Servers accept replicated envelopes only from Tier 1, so a Tier 2
    // server keeps what it stores local.
    if (!self_is_tier1()) {
        spdlog::debug("[{}] not Tier 1; account envelope for {} stays local", name(),
                      record.recipient_pubkey);
        return;
    }
    record.origin_pubkey = crypto::to_base64(keypair_.public_key);
    record.origin_seq    = account_replica_->next_local_seq(unix_ms());
    const auto canonical = account_envelope_canonical(record);
    record.signature = crypto::to_base64(crypto_.ed25519_sign(
        keypair_.private_key,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()),
                                 canonical.size())));

    const auto packed = json::to_msgpack(account_envelope_wire(record));
    std::vector<uint8_t> payload(packed.begin(), packed.end());
    (void)account_replica_->offer({account_envelope_key(record), record.origin_pubkey,
                                   record.origin_seq, record.timestamp, false, payload});

    // Called from HTTP threads; the socket and peer sends belong to the io
    // thread. Peers that miss this catch up from the next digest.
    asio::post(socket_.get_executor(),
               [this, alive = backbone_alive_, payload = std::move(payload)] {
        if (!alive->load()) return;
        for (const auto& p : backbone_targets(false)) {
            (void)send_backbone_packet(p, GossipMsgType::AccountEnvelopeSync, payload);
        }
    });
}

std::size_t GossipService::forget_account_envelopes(const std::vector<std::string>& group_ids,
                                                    const std::vector<std::string>& recipients) {
    if (!account_replica_) return 0;
    // Keys are "keyenv:<group>:<recipient>" (account_envelope_key). A group id
    // holds no ':', so the first ':' after the prefix ends the group.
    constexpr std::string_view prefix = "keyenv:";
    const std::unordered_set<std::string> groups(group_ids.begin(), group_ids.end());
    const std::unordered_set<std::string> keys(recipients.begin(), recipients.end());
    const auto dropped = account_replica_->erase_keys([&](const std::string& key) {
        if (!key.starts_with(prefix)) return false;
        const auto rest = std::string_view(key).substr(prefix.size());
        const auto colon = rest.find(':');
        if (colon == std::string_view::npos) return false;
        return groups.contains(std::string(rest.substr(0, colon))) ||
               keys.contains(std::string(rest.substr(colon + 1)));
    });
    if (dropped > 0) {
        spdlog::info("[{}] dropped {} account envelope(s) of a deleted account", name(), dropped);
    }
    return dropped;
}

void GossipService::handle_account_envelope_sync(const asio::ip::udp::endpoint& sender,
                                                 const std::string& sender_pubkey,
                                                 const uint8_t* payload,
                                                 std::size_t payload_len, Via via) {
    if (!account_replica_ || !account_envelope_sink_) return;
    if (!backbone_sender_verified(sender, sender_pubkey, via, "AccountEnvelopeSync")) return;
    // Tier 1 vouches for every envelope it delivers: it accepted it from a
    // device, or from another Tier 1 server under this same rule.
    if (!is_tier1(sender_pubkey)) {
        deny_sync(sender, sender_pubkey, "AccountEnvelopeSync",
                  "sender is not a current Tier 1 member");
        return;
    }
    try {
        const auto record = account_envelope_from_wire(
            json::from_msgpack(payload, payload + payload_len));
        if (!record) {
            spdlog::warn("[{}] malformed AccountEnvelopeSync from {}", name(),
                         sender.address().to_string());
            return;
        }
        if (const auto error = account_envelope_origin_error(*record)) {
            deny_sync(sender, sender_pubkey, "AccountEnvelopeSync", *error);
            return;
        }
        if (apply_account_envelope(*record)) {
            spdlog::debug("[{}] stored account envelope for {} from origin {}", name(),
                          record->recipient_pubkey, record->origin_pubkey.substr(0, 12));
        }
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to process AccountEnvelopeSync from {}: {}", name(),
                     sender.address().to_string(), e.what());
    }
}

std::optional<std::string> GossipService::account_envelope_origin_error(
    const AccountEnvelopeRecord& record) const {
    // The origin must still be a certified server. It need not still be
    // Tier 1: it was when a Tier 1 server first accepted the envelope, and
    // the envelope outlives later membership changes.
    const auto canonical = account_envelope_canonical(record);
    const bool self_authored = record.origin_pubkey == crypto::to_base64(keypair_.public_key);
    const bool verified =
        self_authored
            ? own_certificate_valid() &&
                  author_signature_valid(canonical, record.origin_pubkey, record.signature)
            : delta_origin_verified(canonical, record.origin_pubkey, record.signature);
    if (!verified) return "origin signature invalid or origin not a certified server";
    return std::nullopt;
}

bool GossipService::apply_account_envelope(const AccountEnvelopeRecord& record) {
    const auto key = account_envelope_key(record);
    if (account_replica_->holds_newer(key, record.timestamp, record.origin_seq)) return false;
    if (!account_envelope_sink_(record)) return false;
    const auto packed = json::to_msgpack(account_envelope_wire(record));
    (void)account_replica_->offer({key, record.origin_pubkey, record.origin_seq,
                                   record.timestamp, false,
                                   std::vector<uint8_t>(packed.begin(), packed.end())});
    return true;
}

void GossipService::save_account_replica() {
    if (!account_replica_) return;
    const auto version = account_replica_->version();
    if (version == account_replica_saved_version_) return;
    if (save_replica_file(*account_replica_, "account", "account_replica")) {
        account_replica_saved_version_ = version;
    } else {
        spdlog::warn("[{}] failed to save the account envelope replica", name());
    }
}

void GossipService::load_account_replica() {
    if (!account_replica_ || !account_envelope_sink_ || account_replica_loaded_) return;
    account_replica_loaded_ = true;
    const auto envelope = storage_.read_file("account", "replica.json");
    if (!envelope) return;

    // Each entry is re-verified exactly as on receipt, so the file's own
    // signature is not what grants authority.
    std::size_t restored = 0, refused = 0;
    try {
        const auto j = json::parse(envelope->data);
        for (const auto& item : j.value("entries", json::array())) {
            if (!item.is_string()) { ++refused; continue; }
            const auto record = account_envelope_from_wire(
                json::from_msgpack(crypto::from_base64(item.get<std::string>())));
            if (!record || account_envelope_origin_error(*record)) {
                ++refused;
                continue;
            }
            if (apply_account_envelope(*record)) ++restored;
        }
    } catch (const std::exception& e) {
        spdlog::warn("[{}] account envelope replica file unreadable: {}", name(), e.what());
        return;
    }
    account_replica_saved_version_ = account_replica_->version();
    spdlog::info("[{}] restored {} account envelope(s) from disk ({} refused)", name(),
                 restored, refused);
}

// ---------------------------------------------------------------------------
// Device presence (backbone only, Tier 1 to Tier 1)
// ---------------------------------------------------------------------------

bool GossipService::record_device_presence(const std::string& node_id, uint64_t now,
                                           std::optional<std::vector<std::string>> lan) {
    const auto result = presence_.record_local(node_id, now, std::move(lan));
    if ((!result.locally_new && !result.lan_changed) || !self_is_tier1()) {
        return result.became_online;
    }
    // A device that arrives here, or changes its LAN endpoints, is announced
    // at once, so a peer on another Tier 1 server sees it within one round
    // trip instead of one interval.
    auto payloads = encode_presence_sync({{node_id, now, presence_.lan_endpoints(node_id, now)}});
    auto targets = backbone_targets(true);
    if (payloads.empty() || targets.empty()) return result.became_online;
    // Called from HTTP threads; the socket and peer sends belong to the io
    // thread. A lost datagram is repeated by the next periodic send.
    asio::post(socket_.get_executor(), [this, alive = backbone_alive_,
                                        targets = std::move(targets),
                                        payloads = std::move(payloads)] {
        if (!alive->load()) return;
        for (const auto& p : targets) {
            for (const auto& payload : payloads) {
                (void)send_backbone_packet(p, GossipMsgType::PresenceSync, payload);
            }
        }
    });
    return result.became_online;
}

void GossipService::start_presence_timer() {
    presence_timer_.expires_after(chrono::seconds(kPresenceSyncIntervalSec));
    presence_timer_.async_wait([this](const asio::error_code& ec) {
        if (ec) return;  // cancelled at shutdown
        send_presence_sync();
        start_presence_timer();
    });
}

void GossipService::send_presence_sync() {
    // Each server sends only what it heard itself, to every Tier 1 peer
    // directly, so presence is never relayed and a time is never refreshed
    // by anyone but the server that heard the device.
    if (!self_is_tier1()) return;
    const auto entries = presence_.local_online(unix_ms() / 1000);
    if (entries.empty()) return;
    const auto targets = backbone_targets(true);
    if (targets.empty()) return;
    const auto payloads = encode_presence_sync(entries);
    for (const auto& p : targets) {
        for (const auto& payload : payloads) {
            (void)send_backbone_packet(p, GossipMsgType::PresenceSync, payload);
        }
    }
}

void GossipService::handle_presence_sync(const asio::ip::udp::endpoint& sender,
                                         const std::string& sender_pubkey,
                                         const uint8_t* payload, std::size_t payload_len,
                                         Via via) {
    if (!backbone_sender_verified(sender, sender_pubkey, via, "PresenceSync")) return;
    if (!is_tier1(sender_pubkey)) {
        deny_sync(sender, sender_pubkey, "PresenceSync", "sender is not a current Tier 1 member");
        return;
    }
    if (!self_is_tier1()) {
        deny_sync(sender, sender_pubkey, "PresenceSync",
                  "this server is not Tier 1 and keeps no shared presence");
        return;
    }
    const auto entries = decode_presence_sync(std::span<const uint8_t>(payload, payload_len));
    if (!entries) {
        deny_sync(sender, sender_pubkey, "PresenceSync", "malformed or oversized payload");
        return;
    }
    const auto merged = presence_.merge_remote(*entries, unix_ms() / 1000);
    if (merged.ahead > 0) {
        deny_sync(sender, sender_pubkey, "PresenceSync",
                  std::to_string(merged.ahead) +
                      " presence time(s) ahead of this server's clock beyond the allowed skew");
    }
}

// ---------------------------------------------------------------------------
// Link token replication (backbone only, Tier 1 to Tier 1)
// ---------------------------------------------------------------------------

namespace {

std::string link_token_canonical(const auth::LinkTokenEvent& e) {
    const auto bytes = auth::link_token_event_signing_bytes(e);
    return std::string(bytes.begin(), bytes.end());
}

}  // namespace

void GossipService::set_link_token_sink(std::function<bool(const auth::LinkTokenEvent&)> sink) {
    link_token_sink_ = std::move(sink);
    load_link_replica();
}

bool GossipService::sign_link_token_event(auth::LinkTokenEvent& event) {
    if (!link_replica_ || expected_network_id_.empty()) return false;
    event.network_id    = expected_network_id_;
    event.origin_pubkey = crypto::to_base64(keypair_.public_key);
    event.origin_seq    = link_replica_->next_local_seq(unix_ms());
    const auto canonical = link_token_canonical(event);
    event.signature = crypto::to_base64(crypto_.ed25519_sign(
        keypair_.private_key,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(canonical.data()),
                                 canonical.size())));
    event.code_signature.clear();
    if (!event.code_hash.empty()) {
        // The code binding is signed on its own, so the event signature and
        // the encodings an earlier release computes stay unchanged.
        const auto binding = auth::link_code_binding_bytes(event);
        event.code_signature = crypto::to_base64(crypto_.ed25519_sign(
            keypair_.private_key, std::span<const uint8_t>(binding)));
    }
    return true;
}

std::size_t GossipService::broadcast_link_token_event(const auth::LinkTokenEvent& event) {
    if (!link_replica_ || event.signature.empty()) return 0;
    // Only Tier 1 holds link tokens; a server outside Tier 1 cannot mint or
    // redeem one (the tree routes are refused there), and keeps nothing.
    if (!self_is_tier1()) {
        spdlog::debug("[{}] not Tier 1; link token event stays local", name());
        return 0;
    }
    const auto packed = json::to_msgpack(auth::link_token_event_to_wire(event));
    std::vector<uint8_t> payload(packed.begin(), packed.end());
    // The entry timestamp is the token's expiry, so prune_expired drops the
    // token's entries together.
    (void)link_replica_->offer({auth::link_token_event_key(event), event.origin_pubkey,
                                event.origin_seq, event.expires_at, false, payload});

    auto targets = backbone_targets(true);
    const std::size_t count = targets.size();
    // Called from HTTP threads; the socket and peer sends belong to the io
    // thread. Peers that miss this catch up from the next digest.
    asio::post(socket_.get_executor(), [this, alive = backbone_alive_,
                                        targets = std::move(targets),
                                        payload = std::move(payload)] {
        if (!alive->load()) return;
        for (const auto& p : targets) {
            (void)send_backbone_packet(p, GossipMsgType::LinkTokenSync, payload);
        }
    });
    return count;
}

void GossipService::handle_link_token_sync(const asio::ip::udp::endpoint& sender,
                                           const std::string& sender_pubkey,
                                           const uint8_t* payload, std::size_t payload_len,
                                           Via via) {
    if (!link_replica_ || !link_token_sink_) return;
    if (!backbone_sender_verified(sender, sender_pubkey, via, "LinkTokenSync")) return;
    if (!is_tier1(sender_pubkey)) {
        deny_sync(sender, sender_pubkey, "LinkTokenSync", "sender is not a current Tier 1 member");
        return;
    }
    if (!self_is_tier1()) {
        deny_sync(sender, sender_pubkey, "LinkTokenSync",
                  "this server is not Tier 1 and holds no link tokens");
        return;
    }
    try {
        const auto event = auth::link_token_event_from_wire(
            json::from_msgpack(payload, payload + payload_len));
        if (!event) {
            spdlog::warn("[{}] malformed LinkTokenSync from {}", name(),
                         sender.address().to_string());
            return;
        }
        if (const auto error = link_token_origin_error(*event)) {
            deny_sync(sender, sender_pubkey, "LinkTokenSync", *error);
            return;
        }
        (void)apply_link_token_event(*event);
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to process LinkTokenSync from {}: {}", name(),
                     sender.address().to_string(), e.what());
    }
}

std::optional<std::string> GossipService::link_token_origin_error(
    const auth::LinkTokenEvent& event) const {
    if (const auto shape = auth::link_token_event_shape_error(event)) return *shape;
    if (expected_network_id_.empty() || event.network_id != expected_network_id_) {
        return "event belongs to another network";
    }
    // The origin must still be a certified server. It was Tier 1 when its
    // event first reached a Tier 1 server; the event outlives later
    // membership changes only until the token's retention ends.
    const auto canonical = link_token_canonical(event);
    const bool self_authored = event.origin_pubkey == crypto::to_base64(keypair_.public_key);
    const bool verified =
        self_authored
            ? own_certificate_valid() &&
                  author_signature_valid(canonical, event.origin_pubkey, event.signature)
            : delta_origin_verified(canonical, event.origin_pubkey, event.signature);
    if (!verified) return "origin signature invalid or origin not a certified server";
    if (!event.code_hash.empty()) {
        // The same origin signs the code binding; the enrollment check above
        // already covers the key.
        const auto binding = auth::link_code_binding_bytes(event);
        if (!author_signature_valid(std::string(binding.begin(), binding.end()),
                                    event.origin_pubkey, event.code_signature)) {
            return "code binding signature invalid";
        }
    }
    return std::nullopt;
}

bool GossipService::apply_link_token_event(const auth::LinkTokenEvent& event) {
    if (!link_token_sink_(event)) return false;
    const auto packed = json::to_msgpack(auth::link_token_event_to_wire(event));
    (void)link_replica_->offer({auth::link_token_event_key(event), event.origin_pubkey,
                                event.origin_seq, event.expires_at, false,
                                std::vector<uint8_t>(packed.begin(), packed.end())});
    return true;
}

void GossipService::save_link_replica() {
    if (!link_replica_) return;
    const auto version = link_replica_->version();
    if (version == link_replica_saved_version_) return;
    if (save_replica_file(*link_replica_, "link_replica", "link_token_replica")) {
        link_replica_saved_version_ = version;
    } else {
        spdlog::warn("[{}] failed to save the link token replica", name());
    }
}

void GossipService::load_link_replica() {
    if (!link_replica_ || !link_token_sink_ || link_replica_loaded_) return;
    link_replica_loaded_ = true;
    const auto envelope = storage_.read_file("link_replica", "replica.json");
    if (!envelope) return;

    // Each event is re-verified exactly as on receipt, so the file's own
    // signature is not what grants authority. Expired tokens are dropped.
    std::size_t restored = 0, refused = 0;
    try {
        const auto j = json::parse(envelope->data);
        for (const auto& item : j.value("entries", json::array())) {
            if (!item.is_string()) { ++refused; continue; }
            const auto event = auth::link_token_event_from_wire(
                json::from_msgpack(crypto::from_base64(item.get<std::string>())));
            if (!event || link_token_origin_error(*event)) {
                ++refused;
                continue;
            }
            if (apply_link_token_event(*event)) {
                ++restored;
            } else {
                ++refused;
            }
        }
    } catch (const std::exception& e) {
        spdlog::warn("[{}] link token replica file unreadable: {}", name(), e.what());
        return;
    }
    link_replica_saved_version_ = link_replica_->version();
    spdlog::info("[{}] restored {} link token event(s) from disk ({} refused or expired)",
                 name(), restored, refused);
}

void GossipService::purge_link_tokens() {
    if (!link_replica_) return;
    link_replica_->clear();
    (void)storage_.delete_file("link_replica", "replica.json");
}

nlohmann::json GossipService::link_sync_status() const {
    return sync_status(link_replica_.get());
}

nlohmann::json GossipService::dns_sync_status() const {
    return sync_status(dns_replica_.get());
}

nlohmann::json GossipService::account_sync_status() const {
    return sync_status(account_replica_.get());
}

nlohmann::json GossipService::tree_sync_status() const {
    auto out = sync_status(tree_replica_.get());
    out["enabled"] = tree_replica_ != nullptr;
    out["transfer_pool_retired"] = tree_transfer_retired_.load();
    out["holds_tree"] = tree_role_active_.load();
    return out;
}

void GossipService::set_tree_role(bool holds_tree) {
    if (holds_tree) {
        tree_copying_.store(false);
        if (tree_role_active_.exchange(true)) return;
        arm_tree_pump();
        // The pool directory may have been deleted while this server held no
        // tree; reconstruction starts a new, empty pool generation.
        if (!tree_transfer_retired_.load()) reconstruct_transfer_pool();
        return;
    }
    tree_role_active_.store(false);
    tree_copying_.store(false);
    tree_head_.store(0);
    {
        std::lock_guard lock(transfer_mutex_);
        pool_has_uncertain_write_ = false;
        pool_position_index_.clear();
        pool_hash_to_position_.clear();
        pool_verified_.clear();
        pool_excluded_.clear();
        pool_temp_hashes_.clear();
        pool_verified_bytes_ = 0;
        pool_excluded_bytes_ = 0;
        pool_temp_bytes_ = 0;
        pool_entry_count_ = 0;
        pool_next_position_ = 1;
        pool_available_ = false;
        pool_reconstructed_ = false;
        outstanding_.clear();
    }
    if (tree_replica_) tree_replica_->clear();
}

// ---------------------------------------------------------------------------
// Tree log replication (backbone only, served by Tier 1)
// ---------------------------------------------------------------------------

void GossipService::enable_tree_stream(
    std::function<std::optional<std::vector<uint8_t>>(uint64_t)> source,
    std::function<void(std::vector<uint8_t>)> sink) {
    tree_replica_ = std::make_unique<sync::OriginReplica>(std::string(kTreeSyncOrigin),
                                                          kTreeReplicaMaxEntries);
    tree_entry_source_ = std::move(source);
    tree_entry_sink_ = std::move(sink);
    tree_assembler_ =
        std::make_unique<sync::EntryAssembler>(kTreeAssemblyBudget, kTreeAssemblyMaxAgeMs);
}

void GossipService::offer_tree_height(uint64_t height) {
    if (!tree_replica_ || height == 0 || !takes_tree_entries()) return;
    uint64_t head = tree_head_.load();
    while (head < height && !tree_head_.compare_exchange_weak(head, height)) {}
    // The payload stays empty: entries are read from the tree log on demand,
    // so the index costs a few dozen bytes per height.
    const auto result = tree_replica_->offer(
        {"h:" + std::to_string(height), std::string(kTreeSyncOrigin), height, height, false, {}});
    if (result == sync::OfferResult::Full) {
        spdlog::warn("[{}] tree sync index is full at {} heights; height {} is not offered",
                     name(), kTreeReplicaMaxEntries, height);
    }
}

void GossipService::set_tree_copying(bool copying) {
    tree_copying_.store(copying);
    if (copying) {
        arm_tree_pump();
    } else if (!tree_role_active_.load()) {
        tree_head_.store(0);
        if (tree_replica_) tree_replica_->clear();
    }
}

bool GossipService::tree_copy_complete(std::size_t members) const {
    const std::size_t faults = security::constants::max_byzantine_faults(members);
    std::lock_guard lock(tree_pump_mutex_);
    return tree_pump_.peers_at(0) > faults &&
           tree_head_.load() + kTreeCurrentSlack >= tree_pump_.common_height(faults);
}

bool GossipService::tree_behind(std::size_t members) const {
    const std::size_t faults = security::constants::max_byzantine_faults(members);
    std::lock_guard lock(tree_pump_mutex_);
    return tree_head_.load() + kTreeCurrentSlack < tree_pump_.common_height(faults);
}

bool GossipService::tree_held_by_quorum(uint64_t height, std::size_t members) const {
    std::lock_guard lock(tree_pump_mutex_);
    return tree_pump_.peers_at(height) >= security::constants::consensus_quorum(members);
}

void GossipService::ask_for_tree_entries(const GossipPeer& peer, uint64_t since) {
    const std::vector<sync::CatchUpRequest> requests{{std::string(kTreeSyncOrigin), since}};
    const auto packed = json::to_msgpack(sync::encode_catch_up(kTreeSyncStream, requests));
    (void)send_backbone_packet(peer, GossipMsgType::SyncRequest,
                               std::vector<uint8_t>(packed.begin(), packed.end()));
}

void GossipService::arm_tree_pump() {
    asio::post(tree_pump_timer_.get_executor(), [this, alive = backbone_alive_] {
        if (!alive->load() || tree_pump_armed_) return;
        tree_pump_armed_ = true;
        run_tree_pump();
    });
}

void GossipService::run_tree_pump() {
    if (!tree_replica_ || !takes_tree_entries()) {
        tree_pump_armed_ = false;
        return;
    }
    const auto targets = backbone_targets(true);
    std::set<std::string> members;
    for (const auto& p : targets) members.insert(p.pubkey);
    const uint64_t head = tree_head_.load();
    const uint64_t now = steady_ms();
    std::vector<sync::CatchUpPump::Ask> asks;
    bool behind = false;
    {
        std::lock_guard lock(tree_pump_mutex_);
        tree_pump_.keep_peers(members);
        asks = tree_pump_.plan(head, now);
        behind = tree_pump_.common_height(0) > head;
    }
    for (const auto& ask : asks) {
        const auto peer = std::find_if(targets.begin(), targets.end(),
                                       [&](const GossipPeer& p) { return p.pubkey == ask.peer; });
        if (peer != targets.end()) ask_for_tree_entries(*peer, ask.since);
    }
    if (behind || tree_copying_.load()) tree_probe_until_ms_ = now + kTreeProbeAfterEntryMs;
    const bool probing = now < tree_probe_until_ms_;
    if (!behind && probing && !targets.empty() &&
        now - tree_probe_last_ms_ >= kTreeProbeIntervalMs) {
        tree_probe_last_ms_ = now;
        ask_for_tree_entries(targets[tree_probe_next_++ % targets.size()], head);
    }
    if (!behind && !probing) {
        tree_pump_armed_ = false;
        return;
    }
    tree_pump_timer_.expires_after(kTreePumpInterval);
    tree_pump_timer_.async_wait([this](const asio::error_code& ec) {
        if (!ec) run_tree_pump();
    });
}

void GossipService::serve_tree_entries(const GossipPeer& peer, uint64_t since) {
    if (!tree_entry_source_ || !tree_role_active_.load()) return;
    std::size_t sent = 0;
    std::size_t bytes = 0;
    for (uint64_t height = since + 1; sent < kTreeSyncMaxEntriesPerRequest; ++height) {
        const auto entry = tree_entry_source_(height);
        if (!entry) break;  // past the head of this server's log
        const auto chunks =
            sync::encode_entry_chunks(kTreeSyncStream, height, *entry, kTreeChunkBytes);
        if (chunks.empty()) {
            spdlog::warn("[{}] tree log entry {} is too large to serve", name(), height);
            break;
        }
        for (const auto& chunk : chunks) {
            const auto packed = json::to_msgpack(chunk);
            (void)send_backbone_packet(peer, GossipMsgType::TreeLogSync,
                                       std::vector<uint8_t>(packed.begin(), packed.end()));
        }
        ++sent;
        bytes += entry->size();
        if (bytes >= kTreeSyncMaxBytesPerRequest) break;
    }
    spdlog::debug("[{}] served {} tree log entr{} after height {} to {}", name(), sent,
                  sent == 1 ? "y" : "ies", since, peer.pubkey.substr(0, 12));
}

void GossipService::handle_tree_log_sync(const asio::ip::udp::endpoint& sender,
                                         const std::string& sender_pubkey,
                                         const uint8_t* payload, std::size_t payload_len,
                                         Via via) {
    if (!backbone_sender_verified(sender, sender_pubkey, via, "TreeLogSync")) return;
    // Entries are pulled only from Tier 1, as every catch-up stream is. The
    // entry's own commit proof is what the receiver trusts, not the sender.
    if (!is_tier1(sender_pubkey)) {
        deny_sync(sender, sender_pubkey, "TreeLogSync", "tree entries are served by Tier 1 only");
        return;
    }
    // Only a Tier 1 member keeps a tree log; a Tier 2 server takes no entry.
    if (!takes_tree_entries()) return;
    if (!tree_assembler_ || !tree_entry_sink_) return;
    const auto doc = json::from_msgpack(payload, payload + payload_len, true, false);
    const auto chunk = sync::decode_entry_chunk(doc, kTreeMaxEntryBytes);
    if (!chunk || chunk->stream != kTreeSyncStream) {
        spdlog::warn("[{}] malformed TreeLogSync from {}", name(), sender.address().to_string());
        return;
    }
    if (auto entry = tree_assembler_->add(sender_pubkey, *chunk, steady_ms())) {
        tree_entry_sink_(std::move(*entry));
        std::lock_guard lock(tree_pump_mutex_);
        tree_pump_.note_entry(sender_pubkey, chunk->seq, steady_ms());
    }
}

nlohmann::json GossipService::sync_status(const sync::OriginReplica* replica) const {
    json out;
    out["tier1"]          = self_is_tier1();
    out["backbone_ip"]    = our_backbone_ip();
    out["backbone_bound"] = backbone_bound_.load();

    json origins = json::array();
    std::map<std::string, sync::PeerSyncStatus> status;
    if (replica) {
        for (const auto& [origin, s] : replica->digest()) {
            origins.push_back({{"origin", origin}, {"max_seq", s.max_seq}, {"count", s.count}});
        }
        status = replica->peer_status();
    }
    out["origins"] = std::move(origins);

    // The membership source reaches into the security layer, so it is
    // consulted outside peers_mutex_.
    std::vector<std::pair<GossipPeer, bool>> snapshot;
    {
        std::lock_guard lock(peers_mutex_);
        for (const auto& p : peers_) {
            if (p.certificate_json.empty()) continue;
            snapshot.emplace_back(
                p, backbone_peers_added_.count(p.mesh_pubkey + "|" + p.backbone_ip) > 0);
        }
    }
    json peers = json::array();
    for (const auto& [p, backbone_peer] : snapshot) {
        json e;
        e["pubkey"]          = p.pubkey;
        e["tier1"]           = is_tier1(p.pubkey);
        e["backbone_ip"]     = p.backbone_ip;
        e["mesh_key_known"]  = !p.mesh_pubkey.empty();
        e["backbone_peer"]   = backbone_peer;
        if (auto it = status.find(p.pubkey); it != status.end()) {
            e["in_sync"]            = it->second.in_sync;
            e["origins_we_lack"]    = it->second.origins_we_lack;
            e["origins_peer_lacks"] = it->second.origins_peer_lacks;
            e["last_digest_ms"]     = it->second.last_digest_ms;
        } else {
            e["in_sync"] = false;
        }
        peers.push_back(std::move(e));
    }
    out["peers"] = std::move(peers);
    return out;
}

// ---------------------------------------------------------------------------
// Democratic NS slot claiming (ns1-ns9 bootstrap nameservers)
// ---------------------------------------------------------------------------

void GossipService::set_our_region(const std::string& region) {
    our_region_ = region;
}

void GossipService::set_dns_base_domain(const std::string& domain) {
    dns_base_domain_ = domain;
    register_known_ns_slots();
}

void GossipService::register_known_ns_slots() {
    if (!dns_ || dns_base_domain_.empty()) return;
    std::vector<NsSlotClaimData> held;
    {
        std::lock_guard lock(mesh_state_mutex_);
        for (const auto& s : ns_slots_) {
            if (s.slot != 0 && !s.server_pubkey.empty() && !s.server_ip.empty()) {
                held.push_back(s);
            }
        }
    }
    for (const auto& s : held) register_ns_slot_in_dns(s);
}

std::optional<uint8_t> GossipService::our_ns_slot() const {
    std::lock_guard lock(mesh_state_mutex_);
    return our_ns_slot_;
}

std::vector<NsSlotClaimData> GossipService::get_ns_slots() const {
    std::lock_guard lock(mesh_state_mutex_);
    std::vector<NsSlotClaimData> result;
    for (const auto& s : ns_slots_) {
        if (s.slot > 0) result.push_back(s);
    }
    return result;
}

void GossipService::try_claim_ns_slot(const std::string& our_public_ip) {
    NsSlotClaimData claim;
    bool claimed = false;
    bool renewed = false;
    {
        std::lock_guard lock(mesh_state_mutex_);
        ns_claim_ip_ = our_public_ip;

        // Don't claim if we already hold a slot. Exception: a pinned holder
        // whose public IP changed (e.g. a restart behind a new address) must
        // renew the claim, or the ns<N> A record keeps advertising the old IP.
        if (our_ns_slot_.has_value()) {
            const auto slot = *our_ns_slot_;
            const auto our_pubkey_b64 = crypto::to_base64(keypair_.public_key);
            const auto& s = ns_slots_[slot - 1];
            if (preferred_ns_slot_ == slot &&
                !s.server_pubkey.empty() &&
                s.server_pubkey == our_pubkey_b64 &&
                s.server_ip != our_public_ip) {
                const std::string old_ip = s.server_ip;
                const auto now = static_cast<uint64_t>(
                    chrono::system_clock::to_time_t(chrono::system_clock::now()));

                // Peers reject a same-holder renewal at or below their accepted
                // timestamp, so a renewal must advance strictly even against a
                // same-second or rolled-back wall clock. At UINT64_MAX no larger
                // value exists: fail closed, leaving the accepted claim untouched.
                if (s.timestamp == UINT64_MAX) {
                    spdlog::warn("[{}] NS slot ns{} renewal refused — held timestamp is "
                                 "at UINT64_MAX and cannot be advanced (fail closed)",
                                 name(), slot);
                    return;
                }

                claim.slot          = slot;
                claim.server_pubkey = our_pubkey_b64;
                claim.server_ip     = our_public_ip;
                claim.region        = our_region_;
                claim.timestamp     = (now > s.timestamp + 1) ? now : (s.timestamp + 1);
                claim.pinned        = true;
                sign_ns_claim(claim);

                // Store locally (same claimant, same slot: peers apply this
                // as an idempotent renewal and refresh the A record).
                ns_slots_[slot - 1] = claim;
                ns_claim_pending_ = false;
                renewed = true;

                spdlog::info("[{}] NS slot ns{} public IP changed ({} -> {}); "
                              "renewing pinned claim",
                              name(), slot, old_ip, our_public_ip);
            } else {
                spdlog::debug("[{}] already hold NS slot ns{}, skipping claim",
                               name(), *our_ns_slot_);
            }
        } else {
            // Claim only after the mesh's slot state is known: a restarting or
            // joining node with an empty table would otherwise claim ns1 and
            // clobber a slot a peer holds. Until then the claim is deferred and
            // re-attempted on the gossip tick.
            if (!ns_state_synced_) {
                ns_claim_pending_ = true;
                spdlog::info("[{}] NS slot claim deferred — slot state not yet synced from the mesh",
                             name());
                return;
            }

            // Pinned: claim exactly that slot or none — the registrar's glue
            // points ns<pin> at us, so holding any other slot advertises a
            // nameserver the registry contradicts. Otherwise take the lowest
            // available slot (1-9).
            uint8_t chosen_slot = 0;
            if (preferred_ns_slot_ != 0) {
                const auto& s = ns_slots_[preferred_ns_slot_ - 1];
                if (s.slot == 0 || s.server_pubkey.empty()) {
                    chosen_slot = preferred_ns_slot_;
                    claim.pinned = true;
                } else {
                    spdlog::warn("[{}] pinned NS slot ns{} is held by {}; not claiming a slot",
                                  name(), preferred_ns_slot_, s.server_pubkey.substr(0, 12));
                    ns_claim_pending_ = true; // retry each tick until it is ours
                    return;
                }
            } else {
                for (uint8_t i = 0; i < 9; ++i) {
                    if (ns_slots_[i].slot == 0 || ns_slots_[i].server_pubkey.empty()) {
                        chosen_slot = i + 1; // slots are 1-based
                        break;
                    }
                }
            }

            if (chosen_slot == 0) {
                spdlog::warn("[{}] all 9 NS slots are claimed, cannot claim a slot", name());
                ns_claim_pending_ = true; // retry each tick until a slot frees
                return;
            }

            auto our_pubkey_b64 = crypto::to_base64(keypair_.public_key);
            auto now = static_cast<uint64_t>(
                chrono::system_clock::to_time_t(chrono::system_clock::now()));

            claim.slot          = chosen_slot;
            claim.server_pubkey = our_pubkey_b64;
            claim.server_ip     = our_public_ip;
            claim.region        = our_region_;
            claim.timestamp     = now;

            sign_ns_claim(claim);

            // Store locally
            ns_slots_[chosen_slot - 1] = claim;
            our_ns_slot_ = chosen_slot;
            ns_claim_pending_ = false;
            claimed = true;

            spdlog::info("[{}] claimed NS slot ns{} (ip={}, region={}, pinned={})",
                          name(), chosen_slot, our_public_ip, our_region_, claim.pinned);
        }
    }
    if (!claimed && !renewed) return;

    // Persist outside the mesh lock (save takes it itself).
    save_ns_slots();

    // Register in DNS and broadcast outside the mesh lock (external calls)
    register_ns_slot_in_dns(claim);
    broadcast_ns_slot_claim(claim);
}

void GossipService::sign_ns_claim(NsSlotClaimData& claim) {
    auto sign_data = ns_claim_sign_payload(claim, claim.pinned).dump();
    std::span<const uint8_t> sign_bytes(
        reinterpret_cast<const uint8_t*>(sign_data.data()), sign_data.size());
    auto sig = crypto_.ed25519_sign(keypair_.private_key, sign_bytes);
    claim.signature = crypto::to_base64(sig);
}

void GossipService::set_ns_opt_out(bool opt_out) {
    std::lock_guard lock(mesh_state_mutex_);
    ns_opt_out_ = opt_out;
    if (opt_out) ns_claim_pending_ = false; // an opt-out node never claims
}

void GossipService::release_ns_slot(uint8_t slot) {
    NsSlotClaimData release;
    bool released = false;
    {
        std::lock_guard lock(mesh_state_mutex_);
        if (slot < 1 || slot > 9) return;
        const auto our_pubkey_b64 = crypto::to_base64(keypair_.public_key);
        auto& existing = ns_slots_[slot - 1];
        if (existing.slot == 0 || existing.server_pubkey.empty() ||
            existing.server_pubkey != our_pubkey_b64) {
            spdlog::warn("[{}] not releasing NS slot ns{}: slot is not held by this server",
                         name(), slot);
            return;
        }

        // A release is the claim message with an empty server_ip, signed like
        // any claim. Only the current holder can release (see the acceptance
        // rule in handle_ns_slot_claim).
        release.slot          = slot;
        release.server_pubkey = our_pubkey_b64;
        release.server_ip     = ""; // release marker
        release.region        = our_region_;
        release.timestamp     = static_cast<uint64_t>(
            chrono::system_clock::to_time_t(chrono::system_clock::now()));
        sign_ns_claim(release);

        NsSlotClaimData cleared; // slot = 0, empty fields
        ns_slots_[slot - 1] = cleared;
        if (our_ns_slot_.has_value() && *our_ns_slot_ == slot) our_ns_slot_.reset();
        ns_claim_pending_ = false;
        released = true;

        spdlog::info("[{}] released NS slot ns{}", name(), slot);
    }
    if (!released) return;

    // Persist outside the mesh lock (save takes it itself).
    save_ns_slots();

    // Remove the ns<N> A record and propagate the release outside the mesh
    // lock (external calls).
    if (dns_) {
        dns_->remove_nameserver("ns" + std::to_string(slot) + "." + dns_base_domain_);
    }
    broadcast_ns_slot_claim(release);
}

void GossipService::broadcast_ns_slot_claim(const NsSlotClaimData& claim) {
    ++test_ns_claim_broadcast_count_;
    json j;
    j["slot"]          = claim.slot;
    j["server_pubkey"] = claim.server_pubkey;
    j["server_ip"]     = claim.server_ip;
    j["region"]        = claim.region;
    j["timestamp"]     = claim.timestamp;
    j["signature"]     = claim.signature;
    // Only pinned claims carry the key: an unpinned claim stays wire-
    // identical to v0.9.3, whose parser does not know the field.
    if (claim.pinned) j["pinned"] = true;

    auto packed = json::to_msgpack(j);
    std::vector<uint8_t> payload(packed.begin(), packed.end());

    std::vector<asio::ip::udp::endpoint> targets;
    {
        std::lock_guard lock(peers_mutex_);
        for (const auto& peer : peers_) {
            if (auto ep = parse_endpoint(peer.endpoint)) targets.push_back(*ep);
        }
    }
    for (const auto& ep : targets) {
        send_packet(ep, GossipMsgType::NsSlotClaim, payload);
    }
}

void GossipService::handle_ns_slot_claim(const asio::ip::udp::endpoint& sender,
                                           const uint8_t* payload,
                                           std::size_t payload_len) {
    try {
        ++test_ns_claim_received_count_;
        auto j = json::from_msgpack(payload, payload + payload_len);

        NsSlotClaimData claim;
        claim.slot          = j.value("slot", uint8_t{0});
        claim.server_pubkey = j.value("server_pubkey", "");
        claim.server_ip     = j.value("server_ip", "");
        claim.region        = j.value("region", "");
        claim.timestamp     = j.value("timestamp", uint64_t{0});
        claim.signature     = j.value("signature", "");

        // v0.9.6: the claimant may be this node itself (a relayed copy of our
        // own claim). Our own key is never in our own peer table, so the
        // certificate gate below would deny our own claims; the verified claim
        // signature already proves possession of the claimant key, so a
        // self-claim skips that gate (and is never re-forwarded, below).
        const auto our_pubkey_b64 = crypto::to_base64(keypair_.public_key);
        const bool self_claim = (claim.server_pubkey == our_pubkey_b64);

        // Validate basic fields
        if (claim.slot < 1 || claim.slot > 9) {
            if (denial_log_allowed(
                    "ns-claim-malformed|" + sender.address().to_string(),
                    std::chrono::steady_clock::now()))
                spdlog::warn("[{}] received NS slot claim with invalid slot {} from {}:{}",
                              name(), claim.slot, sender.address().to_string(), sender.port());
            return;
        }
        if (claim.server_pubkey.empty()) {
            if (denial_log_allowed(
                    "ns-claim-nopubkey|" + sender.address().to_string(),
                    std::chrono::steady_clock::now()))
                spdlog::warn("[{}] received NS slot claim with empty pubkey from {}:{}",
                              name(), sender.address().to_string(), sender.port());
            return;
        }

        // NS slots decide which hosts the registry advertises as nameservers,
        // so a claim is state-mutating ingress. Claims travel epidemically, so
        // the gate binds to the CLAIMANT, not the forwarding sender: the claim
        // signature proves the claimant wrote these fields, and the claimant's
        // stored certificate proves the root enrolled it. No cert, no slot.
        {
            // The v0.9.3 preimage covers the five original fields. A v0.9.4
            // pinned claim signs the six-field preimage; an unpinned claim
            // stays byte-identical to v0.9.3. The claim is "pinned" only
            // when the pinned preimage verifies — a stripped or forged
            // "pinned" key fails both.
            bool sig_ok = false;
            try {
                const auto pk  = crypto::from_base64(claim.server_pubkey);
                const auto sig = crypto::from_base64(claim.signature);
                if (pk.size() == crypto::kEd25519PublicKeySize &&
                    sig.size() == crypto::kEd25519SignatureSize) {
                    crypto::Ed25519PublicKey pubkey{};
                    crypto::Ed25519Signature signature{};
                    std::memcpy(pubkey.data(), pk.data(), pk.size());
                    std::memcpy(signature.data(), sig.data(), sig.size());
                    const auto verify = [&](const json& preimage) {
                        const auto data = preimage.dump();
                        return crypto_.ed25519_verify(
                            pubkey,
                            std::span<const uint8_t>(
                                reinterpret_cast<const uint8_t*>(data.data()),
                                data.size()),
                            signature);
                    };
                    sig_ok = verify(ns_claim_sign_payload(claim, false));
                    if (!sig_ok) {
                        sig_ok = verify(ns_claim_sign_payload(claim, true));
                        claim.pinned = sig_ok;
                    }
                }
            } catch (...) {}
            if (!sig_ok) {
                if (denial_log_allowed(
                        "ns-claim-sig|ns" + std::to_string(claim.slot) + "|" +
                            claim.server_pubkey + "|" + sender.address().to_string(),
                        std::chrono::steady_clock::now()))
                    spdlog::warn("[{}] DENIED NS slot claim for ns{} from {}:{} — claim "
                                  "signature does not verify against the claimant key",
                                  name(), claim.slot, sender.address().to_string(),
                                  sender.port());
                return;
            }
        }
        if (!self_claim && !peer_certificate_is_root_signed(claim.server_pubkey)) {
            if (denial_log_allowed(
                    "ns-claim-cert|ns" + std::to_string(claim.slot) + "|" +
                        claim.server_pubkey + "|" + sender.address().to_string(),
                    std::chrono::steady_clock::now()))
                spdlog::warn("[{}] DENIED NS slot claim for ns{} from {}:{} — claimant is "
                              "not a cert-verified enrolled peer", name(), claim.slot,
                              sender.address().to_string(), sender.port());
            return;
        }

        NsSlotClaimData accepted_claim;
        bool accepted = false;
        bool released = false;
        {
            std::lock_guard lock(mesh_state_mutex_);

            auto& existing = ns_slots_[claim.slot - 1];
            const bool displaced_ours =
                !existing.server_pubkey.empty() && existing.server_pubkey == our_pubkey_b64;
            const std::string old_holder = existing.server_pubkey;
            const std::string our_old_ip = existing.server_ip;

            // v0.9.6 relay-loop guard: a byte-identical copy of a claim we
            // already hold is a duplicate delivery, not a renewal. Re-accepting
            // it would re-forward the claim to every peer; with three or more
            // relayers the copies circulate indefinitely (10-13 storm: four
            // new relayers drove ~2350 claim copies/sec at the root).
            if (!existing.server_pubkey.empty() && existing.slot == claim.slot &&
                existing.server_pubkey == claim.server_pubkey &&
                existing.server_ip == claim.server_ip &&
                existing.region == claim.region &&
                existing.timestamp == claim.timestamp &&
                existing.signature == claim.signature &&
                existing.pinned == claim.pinned) {
                if (self_claim && !our_ns_slot_.has_value())
                    our_ns_slot_ = claim.slot; // bookkeeping only
                return; // silent: no state change, no log, no forward
            }

            if (claim.server_ip.empty()) {
                // Release: an empty server_ip is the release marker. Only the
                // current holder may release its slot; any other release is
                // rejected like a non-holder claim.
                if (existing.slot != 0 && !existing.server_pubkey.empty() &&
                    existing.server_pubkey == claim.server_pubkey) {
                    NsSlotClaimData cleared; // slot = 0, empty fields
                    ns_slots_[claim.slot - 1] = cleared;
                    if (our_ns_slot_.has_value() && *our_ns_slot_ == claim.slot) {
                        our_ns_slot_.reset();
                        ns_claim_pending_ = false;
                    }
                    released = true;
                    spdlog::info("[{}] NS slot ns{} released by its holder",
                                  name(), claim.slot);
                } else if (existing.slot == 0 || existing.server_pubkey.empty()) {
                    // Already empty: duplicate delivery of a release we have
                    // applied. Silent no-op (v0.9.6).
                    return;
                } else {
                    if (denial_log_allowed(
                            "ns-claim-release|ns" + std::to_string(claim.slot) + "|" +
                                claim.server_pubkey + "|" + sender.address().to_string(),
                            std::chrono::steady_clock::now()))
                        spdlog::warn("[{}] rejected NS slot release for ns{} — release "
                                      "claimant {} but the slot is held by {}",
                                      name(), claim.slot, claim.server_pubkey,
                                      existing.server_pubkey);
                    return;
                }
            } else if (existing.slot == 0 || existing.server_pubkey.empty()) {
                // Slot is empty — accept
                existing = claim;
                accepted_claim = claim;
                accepted = true;
                spdlog::info("[{}] accepted NS slot claim: ns{} -> {} (ip={}, region={}, pinned={})",
                              name(), claim.slot, claim.server_pubkey, claim.server_ip,
                              claim.region, claim.pinned);
            } else if (existing.server_pubkey == claim.server_pubkey) {
                // Idempotent renewal by the current holder: refresh ip/region/timestamp,
                // but only with a strictly greater timestamp. An older or equal claim is
                // a replayed or conflicting renewal and would roll back an accepted
                // cutover; the holder always advances strictly (try_claim_ns_slot).
                // Residual: legacy equal-timestamp pairs can still diverge first-wins
                // across peers; a full fix needs a sequence in the signed preimage.
                if (claim.timestamp <= existing.timestamp) {
                    if (denial_log_allowed(
                            "ns-claim-stale|ns" + std::to_string(claim.slot) + "|" +
                                claim.server_pubkey + "|" + sender.address().to_string(),
                            std::chrono::steady_clock::now()))
                        spdlog::warn("[{}] rejected stale/conflicting NS slot renewal "
                                     "for ns{} from holder {} — claim ts {} not greater "
                                     "than accepted ts {} (replay or equal-version "
                                     "conflict)",
                                     name(), claim.slot, claim.server_pubkey,
                                     claim.timestamp, existing.timestamp);
                    return;
                }
                existing = claim;
                accepted_claim = claim;
                accepted = true;
                spdlog::info("[{}] renewed NS slot ns{} for holder {} (ip={}, region={})",
                              name(), claim.slot, claim.server_pubkey, claim.server_ip,
                              claim.region);
            } else if (claim.pinned && !existing.pinned) {
                // A pinned claimant takes the slot from an UNPINNED holder
                // only. Pinned-over-pinned and unpinned-over-holder are
                // rejected below — never a silent clobber.
                existing = claim;
                accepted_claim = claim;
                accepted = true;
                spdlog::info("[{}] accepted pinned NS slot claim: ns{} moved from {} "
                              "to pinned claimant {}",
                              name(), claim.slot, old_holder, claim.server_pubkey);
            } else {
                if (denial_log_allowed(
                        "ns-claim-holder|ns" + std::to_string(claim.slot) + "|" +
                            claim.server_pubkey + "|" + sender.address().to_string(),
                        std::chrono::steady_clock::now()))
                    spdlog::warn("[{}] rejected NS slot claim for ns{} — claimant {} does "
                                  "not hold the slot (holder {}) and does not displace it "
                                  "(holder renewal or pinned-over-unpinned only)",
                                  name(), claim.slot, claim.server_pubkey,
                              existing.server_pubkey);
                return;
            }

            // Applied slot state from the mesh is a sync signal.
            ns_state_synced_ = true;

            if (accepted) {
                if (claim.server_pubkey != our_pubkey_b64 && displaced_ours) {
                    // A pinned claim displaced our slot. Re-claim a free slot
                    // on subsequent ticks instead of one-shot: remember the IP
                    // we were advertising; on_gossip_tick retries while
                    // ns_claim_pending_ stays set.
                    our_ns_slot_.reset();
                    ns_claim_ip_ = our_old_ip;
                    ns_claim_pending_ = true;
                    spdlog::warn("[{}] our NS slot ns{} was displaced by pinned "
                                  "claimant {}; will re-claim on the next tick",
                                  name(), claim.slot, claim.server_pubkey);
                } else if (claim.server_pubkey == our_pubkey_b64 &&
                           !our_ns_slot_.has_value()) {
                    // We hold this slot (a re-broadcast of a claim we made, or a
                    // renewal that arrived before our own bookkeeping).
                    our_ns_slot_ = claim.slot;
                }
            }
        }
        if (released) {
            // Slot state changed: persist before propagating, outside the
            // mesh lock (save takes it itself).
            save_ns_slots();
            // Remove the ns<N> A record and propagate the release outside the
            // mesh lock (external calls).
            if (dns_) {
                dns_->remove_nameserver("ns" + std::to_string(claim.slot) +
                                         "." + dns_base_domain_);
            }
            {
                std::vector<asio::ip::udp::endpoint> targets;
                std::lock_guard lock(peers_mutex_);
                for (const auto& peer : peers_) {
                    auto ep = parse_endpoint(peer.endpoint);
                    if (ep && *ep != sender) targets.push_back(*ep);
                }
                std::vector<uint8_t> fwd_payload(payload, payload + payload_len);
                for (const auto& ep : targets) {
                    send_packet(ep, GossipMsgType::NsSlotClaim, fwd_payload);
                }
            }
            return;
        }
        if (!accepted) return;

        // Slot state changed: persist before propagating, outside the mesh
        // lock (save takes it itself).
        save_ns_slots();

        // Register in DNS and forward outside the mesh lock (external calls)
        register_ns_slot_in_dns(accepted_claim);

        // v0.9.6: never re-forward our own claim — we are its original
        // sender; a relayed copy reaching us re-applies bookkeeping only.
        if (self_claim) return;

        {
            std::vector<asio::ip::udp::endpoint> targets;
            std::lock_guard lock(peers_mutex_);
            for (const auto& peer : peers_) {
                auto ep = parse_endpoint(peer.endpoint);
                if (ep && *ep != sender) targets.push_back(*ep);
            }
            std::vector<uint8_t> fwd_payload(payload, payload + payload_len);
            for (const auto& ep : targets) {
                send_packet(ep, GossipMsgType::NsSlotClaim, fwd_payload);
            }
        }
    } catch (const std::exception& e) {
        spdlog::warn("[{}] failed to parse NS slot claim from {}:{}: {}",
                      name(), sender.address().to_string(), sender.port(), e.what());
    }
}

void GossipService::register_ns_slot_in_dns(const NsSlotClaimData& claim) {
    if (!dns_) return;

    std::string ns_fqdn = "ns" + std::to_string(claim.slot) + "." + dns_base_domain_;
    dns_->add_nameserver(ns_fqdn, claim.server_ip);
    spdlog::debug("[{}] registered DNS NS record: {} -> {}",
                   name(), ns_fqdn, claim.server_ip);
}

bool GossipService::denial_log_allowed(const std::string& key,
                                       std::chrono::steady_clock::time_point now) {
    std::lock_guard lock(denial_log_mutex_);
    // Bound the map: prune expired entries once it grows past the cap.
    if (denial_log_last_.size() > 512) {
        for (auto it = denial_log_last_.begin(); it != denial_log_last_.end();) {
            if (now - it->second > std::chrono::seconds(60))
                it = denial_log_last_.erase(it);
            else
                ++it;
        }
    }
    const auto it = denial_log_last_.find(key);
    if (it != denial_log_last_.end() && now - it->second < std::chrono::seconds(60))
        return false;
    denial_log_last_[key] = now;
    return true;
}

std::optional<std::uint64_t> GossipService::send_fail_log_due(
        const std::string& dest, std::chrono::steady_clock::time_point now) {
    std::lock_guard lock(send_fail_mutex_);
    // Bound the map: prune quiet destinations once it grows past the cap.
    if (send_fail_.size() > 512) {
        for (auto it = send_fail_.begin(); it != send_fail_.end();) {
            if (now - it->second.last_log > std::chrono::seconds(60))
                it = send_fail_.erase(it);
            else
                ++it;
        }
    }
    auto& st = send_fail_[dest];
    if (st.last_log != std::chrono::steady_clock::time_point{} &&
        now - st.last_log < std::chrono::seconds(60)) {
        ++st.suppressed;
        return std::nullopt;
    }
    const auto suppressed = st.suppressed;
    st.last_log = now;
    st.suppressed = 0;
    return suppressed;
}

void GossipService::note_send_failure(const std::string& dest, const std::string& error) {
    const auto due = send_fail_log_due(dest, std::chrono::steady_clock::now());
    if (!due) return;
    if (*due > 0) {
        spdlog::warn("[{}] send to {} failed: {} ({} earlier failure(s) suppressed "
                     "in the last 60 s)", name(), dest, error, *due);
    } else {
        spdlog::warn("[{}] send to {} failed: {}", name(), dest, error);
    }
}

// ---------------------------------------------------------------------------
// Security transport (ISecurityTransport)
// ---------------------------------------------------------------------------
//
// The packet signature is the only authentication applied here. No trust-tier
// check, no parse, no forward: the security layer binds the envelope to the
// signer and decides every fan-out, so gossip cannot amplify a hostile message.

void GossipService::set_security_sink(security::SecuritySink sink) {
    security_sink_ = std::move(sink);
}

void GossipService::set_peer_certified_callback(
    std::function<void(const security::NodeId&)> cb) {
    peer_certified_cb_ = std::move(cb);
}

bool GossipService::find_peer_endpoint_by_pubkey(std::string_view b64,
                                                 asio::ip::udp::endpoint& out) const {
    std::lock_guard lock(peers_mutex_);
    for (const auto& p : peers_) {
        // Canonical compare: the same key has several base64 spellings.
        if (crypto::canonical_key_b64(p.pubkey) != b64) continue;
        auto ep = parse_endpoint(p.endpoint);
        if (!ep) return false;
        out = *ep;
        return true;
    }
    return false;
}

void GossipService::handle_security_envelope(const uint8_t* sender_pubkey,
                                             const uint8_t* payload, std::size_t len) {
    // Fail-closed membership gate, mirroring every other state-mutating
    // gossip ingress path: once the mesh is formed (some peer holds a
    // root-signed certificate), a packet that reaches the Tier 1 security
    // plane must have been signed by one of them. A stranger can otherwise
    // reach the router line rate with bytes it signed itself, and the
    // outbound refusal is hollow if the inbound one is not.
    //
    // The exemption is per-kind, not a category. Each exempt kind names a
    // sender this node's certificate table may not hold yet, and each is
    // authorized somewhere that protocol state decides: transport enrollment
    // authorizes the peer; attestation evaluates Tier 1 eligibility. It is
    // the reverse of the old assumption that attestation certifies anyone.
    //   AttestationChallenge — the pinned anchor issues the founding
    //     challenges before its certificate has converged into a peer's
    //     table; the router admits the anchor pre-quorum and current members
    //     once an epoch is active, then applies the production budget.
    //   AttestationEvidence — the subject was certified before it was ever
    //     challenged; an envelope that names no live challenge this node
    //     issued is refused before any verification work.
    //   DkgTranscriptAttest / GenesisEligibilityAttest — sent by the founding
    //     set, anchor included; GenesisService accepts only a signature as a
    //     founder over the founding transcript, and a stranger holds none of
    //     those keys.
    // A ParticipationChallenge is NOT exempt: only current members, all of
    // them certified, ever issue one, and never before an epoch is active.
    // While no peer is certified (mesh not yet formed) the gate is inert for
    // everyone, and ServerHello/PeerExchange is still the only way
    // certificates enter.
    const auto sender_b64 =
        crypto::to_base64(std::span<const uint8_t>{sender_pubkey, 32});

    // Decode just enough to learn the kind. A malformed envelope falls
    // through to the size check and the sink's own decode, which rejects it;
    // we do not gate on a kind we cannot read.
    const auto decoded =
        security::decode_security_message(std::span<const uint8_t>{payload, len});
    const bool is_exempt_kind = std::holds_alternative<security::SecurityMessage>(decoded) &&
        (std::get<security::SecurityMessage>(decoded).kind ==
             security::SecurityMessageKind::AttestationChallenge ||
         std::get<security::SecurityMessage>(decoded).kind ==
             security::SecurityMessageKind::AttestationEvidence ||
         std::get<security::SecurityMessage>(decoded).kind ==
             security::SecurityMessageKind::DkgTranscriptAttest ||
         std::get<security::SecurityMessage>(decoded).kind ==
             security::SecurityMessageKind::GenesisEligibilityAttest);

    if (!is_exempt_kind) {
        bool any_certified = false;
        {
            std::lock_guard lock(peers_mutex_);
            any_certified = has_root_pubkey_ &&
                            std::any_of(peers_.begin(), peers_.end(),
                                        [&](const GossipPeer& p) {
                                            return !p.certificate_json.empty();
                                        });
            if (any_certified && !peer_certificate_is_root_signed_locked(sender_b64)) {
                ++security_envelope_drops_;
                ++security_drops_since_warn_;
                const auto now = chrono::steady_clock::now();
                if (now - security_drop_warn_at_ >= chrono::seconds(10)) {
                    spdlog::warn(
                        "[{}] dropped {} security envelope(s) from uncertified sender "
                        "{}:{}, latest {} bytes", name(), security_drops_since_warn_,
                        remote_endpoint_.address().to_string(), remote_endpoint_.port(), len);
                    security_drop_warn_at_ = now;
                    security_drops_since_warn_ = 0;
                }
                return;
            }
        }
    }

    if (len > security::constants::kMaxSecurityMessageBytes) {
        // A peer can repeat this at line rate; keep the log from becoming the
        // amplifier.
        ++security_drops_since_warn_;
        const auto now = chrono::steady_clock::now();
        if (now - security_drop_warn_at_ >= chrono::seconds(10)) {
            spdlog::warn("[{}] dropped {} oversized security envelope(s), latest {} bytes from {}:{}",
                          name(), security_drops_since_warn_, len,
                          remote_endpoint_.address().to_string(), remote_endpoint_.port());
            security_drop_warn_at_ = now;
            security_drops_since_warn_ = 0;
        }
        return;
    }

    if (!security_sink_) {
        spdlog::debug("[{}] security envelope dropped: no sink", name());
        return;
    }

    security::NodeId sender{};
    std::memcpy(sender.bytes.data(), sender_pubkey, sender.bytes.size());
    security_sink_(sender, std::span<const uint8_t>{payload, len});
}

bool GossipService::own_certificate_valid() const {
    const auto b64 = crypto::to_base64(keypair_.public_key);
    std::lock_guard lock(peers_mutex_);
    if (!has_root_pubkey_ || is_revoked(b64) || !our_certificate_) return false;
    try {
        return our_certificate_->server_pubkey == b64 && verify_cert_core(*our_certificate_);
    } catch (...) {
        return false;
    }
}

bool GossipService::peer_is_root_certified(const security::NodeId& peer) const {
    const auto b64 = crypto::to_base64(peer.bytes);
    if (peer.bytes == keypair_.public_key) {
        // The peers table never lists this node; its own loaded certificate
        // answers for it under the same rules, or every node computes an
        // eligibility state no other node can agree with.
        return own_certificate_valid();
    }
    return peer_certificate_is_root_signed(b64);
}

bool GossipService::send_to(const security::NodeId& peer,
                            std::span<const uint8_t> envelope) {
    if (envelope.size() > security::constants::kMaxSecurityMessageBytes) {
        note_send_failure(crypto::to_base64(peer.bytes),
                          "envelope exceeds the security message bound");
        return false;
    }
    if (peer.bytes == keypair_.public_key) return false;

    const auto peer_b64 = crypto::to_base64(peer.bytes);
    asio::ip::udp::endpoint target;
    if (!find_peer_endpoint_by_pubkey(peer_b64, target)) {
        // Tracked #9: callers rarely check the bool; record the drop here.
        note_send_failure(peer_b64, "no usable endpoint for peer");
        return false;
    }

    send_packet(target, GossipMsgType::SecurityEnvelope,
                std::vector<uint8_t>(envelope.begin(), envelope.end()));
    return true;
}

std::size_t GossipService::broadcast(std::span<const uint8_t> envelope) {
    if (envelope.size() > security::constants::kMaxSecurityMessageBytes) return 0;

    // Snapshot under the lock, send with it released (send_packet is not to be
    // called under peers_mutex_).
    std::vector<asio::ip::udp::endpoint> targets;
    {
        const auto our_b64 = crypto::to_base64(keypair_.public_key);
        std::lock_guard lock(peers_mutex_);
        targets.reserve(peers_.size());
        for (const auto& p : peers_) {
            if (crypto::canonical_key_b64(p.pubkey) == our_b64) continue;
            if (auto ep = parse_endpoint(p.endpoint)) targets.push_back(*ep);
        }
    }

    const std::vector<uint8_t> payload(envelope.begin(), envelope.end());
    for (const auto& ep : targets) {
        send_packet(ep, GossipMsgType::SecurityEnvelope, payload);
    }
    return targets.size();
}

} // namespace nexus::gossip
