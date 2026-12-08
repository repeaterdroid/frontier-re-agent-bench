#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <optional>

namespace mvcc {

enum class TxStatus { ACTIVE, COMMITTED, ABORTED };

struct Version {
    uint64_t xmin = 0;         // creating tx_id
    uint64_t xmax = 0;         // deleting/overwriting tx_id (0 if none)
    bool     deleted = false;  // tombstone marker if created by delete? No: overwrite sets xmax on old & pushes new Version; delete sets xmax on old!
    int64_t  value = 0;
};

struct Txn {
    uint64_t id = 0;
    uint64_t start_ts = 0;
    uint64_t commit_ts = 0;
    TxStatus status = TxStatus::ACTIVE;
    std::set<uint64_t> snap_committed; // tx_ids committed strictly before start_ts
    std::set<int32_t>  read_keys;
    std::set<int32_t>  write_keys;
    bool in_rw = false;
    bool out_rw = false;
};

enum class WriteResult { OK, BLOCKED_WAIT, DEADLOCK_ABORTED, WRITE_CONFLICT_ABORTED, INVALID_TX };
enum class CommitResult { COMMITTED, SSI_SERIALIZATION_FAILURE, INVALID_TX };

class MvccEngine {
public:
    MvccEngine();

    uint64_t begin_tx();
    std::optional<int64_t> read(uint64_t tx_id, int32_t key);
    WriteResult write(uint64_t tx_id, int32_t key, int64_t val);
    WriteResult erase(uint64_t tx_id, int32_t key);
    CommitResult commit(uint64_t tx_id);
    bool abort(uint64_t tx_id);

    TxStatus status_of(uint64_t tx_id) const;

    // Internal subsystem hooks across translation units
    bool is_version_visible(const Txn& reader, const Version& ver) const;
    void record_siread_and_check_rw_on_read(uint64_t reader_tx, int32_t key);
    void record_rw_conflicts_on_write(uint64_t writer_tx, int32_t key);
    bool has_dangerous_ssi_structure(uint64_t committing_tx) const;
    bool add_wait_edge_or_detect_cycle(uint64_t waiter_tx, uint64_t holder_tx);
    void release_all_tx_locks_and_edges(uint64_t tx_id);

    uint64_t next_tx_id_ = 1;
    uint64_t logical_ts_ = 1;
    std::map<uint64_t, Txn> txns_;
    std::map<int32_t, std::vector<Version>> chains_;     // oldest -> newest
    std::map<int32_t, uint64_t> write_locks_;            // key -> active holder tx_id
    std::map<int32_t, std::set<uint64_t>> siread_locks_; // key -> tx_ids that read key
    std::map<uint64_t, std::set<uint64_t>> rw_out_;      // T1 -> {T2} meaning T1 --rw--> T2
    std::map<uint64_t, std::set<uint64_t>> wait_for_;    // waiter -> {holder}
};

} // namespace mvcc

#include <array>
#include <cstddef>
#include <cstdint>

namespace v3x_pipe {

static constexpr std::size_t kCacheSlots     = 12;
static constexpr std::size_t kMerkleBuckets  = 16;
static constexpr std::size_t kMaxBatchOps    = 64;
static constexpr std::size_t kMaxJournalRecs = 256;
static constexpr std::size_t kMaxAuthRows    = 96;
static constexpr uint32_t    kFrameMagic     = 0x56335850U;

static constexpr uint8_t kOpUpsert      = 1U;
static constexpr uint8_t kOpDelete      = 2U;
static constexpr uint8_t kOpSpeculative = 3U;
static constexpr uint8_t kOpCkptCut     = 4U;

struct SysConfig {
    uint16_t initial_epoch16 = 0xFFFBU;
    uint16_t cache_capacity = kCacheSlots;
    uint32_t quota_burst = 64U;
    uint32_t quota_refill_per_epoch = 8U;
    uint32_t domain_salt = 0U;
};

struct WireOp {
    uint8_t  op_kind = 0U;
    uint8_t  flags = 0U;
    uint16_t pin_ttl = 0U;
    uint64_t logical_key = 0ULL;
    int64_t  raw_payload = 0LL;
};

struct StampedOp {
    uint32_t seq_no = 0U;
    uint16_t op_epoch16 = 0U;
    uint16_t pin_until16 = 0U;
    uint8_t  op_kind = 0U;
    uint8_t  flags = 0U;
    uint64_t logical_key = 0ULL;
    int64_t  raw_payload = 0LL;
};

struct BatchCursor {
    uint16_t cursor_epoch16 = 0U;
    uint32_t next_seq_no = 1U;
    uint32_t epoch_wraps = 0U;
    std::size_t read_idx = 0U;
    std::size_t write_len = 0U;
    std::array<StampedOp, kMaxBatchOps> queue{};
};

struct QuotaLimiter {
    uint32_t tokens_avail = 0U;
    uint32_t burst_cap = 0U;
    uint32_t refill_rate = 0U;
    uint16_t last_epoch16 = 0U;
    uint32_t admitted_ops = 0U;
    uint32_t throttled_ops = 0U;
    std::array<uint32_t, 8> shard_credits{};
};

struct AuthRow {
    uint64_t key = 0ULL;
    int64_t  value = 0LL;
    uint16_t epoch16 = 0U;
    bool     occupied = false;
};

struct JournalEntry {
    uint32_t lsn = 0U;
    uint16_t epoch16 = 0U;
    uint8_t  op_kind = 0U;
    uint8_t  committed = 0U;
    uint8_t  from_writeback = 0U;
    uint64_t key = 0ULL;
    int64_t  value = 0LL;
    uint32_t crc = 0U;
};

struct CkptJournal {
    std::array<JournalEntry, kMaxJournalRecs> entries{};
    std::size_t len = 0U;
    uint32_t next_lsn = 1U;
    bool has_fuzzy_cut = false;
    uint16_t fuzzy_cut_epoch16 = 0U;
    std::array<AuthRow, kMaxAuthRows> baseline{};
    uint32_t writeback_flushes = 0U;
};

struct ScrubReport {
    uint32_t scanned = 0U;
    uint32_t quarantined_count = 0U;
    uint32_t crc_faults = 0U;
    uint64_t scrub_digest = 0ULL;
};

struct CacheSlot {
    uint64_t key = 0ULL;
    int64_t  value = 0LL;
    uint16_t epoch16 = 0U;
    uint16_t pin_until16 = 0U;
    bool     dirty = false;
    bool     ref_bit = false;
    bool     occupied = false;
};

struct ClockCache {
    std::array<CacheSlot, kCacheSlots> slots{};
    std::size_t clock_hand = 0U;
    std::size_t active_count = 0U;
    uint32_t evictions = 0U;
    uint32_t dirty_writebacks = 0U;
};

struct CacheOutcome {
    bool     ok = false;
    bool     had_prev_for_key = false;
    int64_t  prev_val = 0LL;
    uint16_t prev_epoch16 = 0U;
    bool     evicted_other = false;
    uint64_t evicted_key = 0ULL;
    int64_t  evicted_val = 0LL;
    uint16_t evicted_epoch16 = 0U;
};

struct StateMerkle {
    std::array<uint64_t, kMerkleBuckets> bucket_acc{};
    uint32_t merkle_salt = 0U;
    uint64_t updates_applied = 0ULL;
};

void     config_init(SysConfig& cfg, uint32_t domain_salt, bool stress_profile);
int16_t  epoch16_diff(uint16_t a, uint16_t b);
uint16_t epoch16_add(uint16_t e, uint16_t delta);
uint64_t mix64(uint64_t x, uint32_t salt);
uint32_t crc32_bytes(const uint8_t* data, std::size_t len, uint32_t seed);

std::size_t wire_encode(uint8_t* out, std::size_t cap, uint16_t batch_seq, uint16_t base_epoch16, const WireOp* ops, std::size_t count);
bool        wire_decode(const uint8_t* buf, std::size_t len, uint16_t* out_seq, uint16_t* out_base_epoch, WireOp* out_ops, std::size_t max_ops, std::size_t* out_count);

void cursor_init(BatchCursor& cur, uint16_t start_epoch16);
bool cursor_ingest(BatchCursor& cur, const WireOp* ops, std::size_t count);
bool cursor_pop(BatchCursor& cur, StampedOp& out_op);

void quota_init(QuotaLimiter& ql, const SysConfig& cfg);
bool quota_admit(QuotaLimiter& ql, const StampedOp& op, uint32_t cost);

void        journal_init(CkptJournal& jr);
bool        journal_append(CkptJournal& jr, uint64_t key, int64_t val, uint16_t epoch16, uint8_t op_kind, uint8_t committed, uint8_t from_wb);
void        journal_begin_fuzzy_ckpt(CkptJournal& jr, uint16_t cut_epoch16, const AuthRow* live_rows, std::size_t n_rows);
std::size_t journal_replay_fuzzy(const CkptJournal& jr, const bool* quarantine_flags, AuthRow* out_rows, std::size_t max_rows);

ScrubReport scrubber_run(const CkptJournal& jr, bool* out_quarantine_flags, std::size_t max_flags);

void         cache_init(ClockCache& cc);
bool         cache_is_pinned(uint16_t cur_epoch16, uint16_t pin_until16);
bool         cache_contains(const ClockCache& cc, uint64_t key);
bool         cache_remove(ClockCache& cc, uint64_t key, int64_t* out_old_val, uint16_t* out_old_ep);
CacheOutcome cache_stage(ClockCache& cc, uint64_t key, int64_t val, uint16_t op_epoch16, uint16_t pin_until16, bool dirty, CkptJournal* jr);

void     merkle_init(StateMerkle& mk, uint32_t salt);
uint64_t merkle_leaf_hash(uint64_t key, int64_t val, uint16_t epoch16, uint32_t salt);
void     merkle_apply_delta(StateMerkle& mk, uint64_t key, bool had_old, int64_t old_val, uint16_t old_epoch16, bool has_new, int64_t new_val, uint16_t new_epoch16);
uint64_t merkle_root(const StateMerkle& mk);
uint64_t merkle_canonical_root(const AuthRow* rows, std::size_t n_rows, uint32_t salt);

int execute_smoke_suite();
int execute_wraparound_stress(uint32_t seed);

} // namespace v3x_pipe
