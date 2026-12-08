#include "engine_api.hpp"

namespace {

static constexpr int32_t kLutA[8] = {65536, 46341, 0, -46341, -65536, -46341, 0, 46341};
static constexpr int32_t kLutB[4] = {58982, 54067, 50790, 47514};

__attribute__((noinline)) int32_t reflect_prism_normal_q16(
    int32_t vel_q16,
    int32_t u_q16,
    int32_t drag_q16,
    int32_t lim_q16,
    uint32_t mode,
    uint32_t* out_flag
) {
    int32_t n_comp = kLutA[mode & 7U];
    int32_t fric = kLutB[mode & 3U];
    int32_t proj = static_cast<int32_t>((static_cast<int64_t>(u_q16) * n_comp) >> 16);
    int32_t base_v = static_cast<int32_t>((static_cast<int64_t>(vel_q16) * fric + 0x2000LL) >> 16);
    int32_t cand = base_v + u_q16 - (proj >> 2);
    if (cand > lim_q16) { *out_flag |= 1U; cand = lim_q16; }
    if (cand < -lim_q16) { *out_flag |= 2U; cand = -lim_q16; }
    return cand;
}

__attribute__((noinline)) uint32_t fold_ricochet_tag32(
    uint32_t prev_acc,
    int32_t x_q16,
    int32_t y_q16,
    uint32_t mask,
    uint32_t salt
) {
    uint32_t a = prev_acc ^ (static_cast<uint32_t>(x_q16) * 0x165667B1U);
    uint32_t b = (static_cast<uint32_t>(y_q16) ^ mask) + salt + kDomainTag;
    a ^= (b << 10) | (b >> 22);
    a *= 0xD3A2646CU;
    a ^= a >> 15;
    b ^= (a << 14) | (a >> 18);
    return (a ^ b) + (mask * 0x45D9F3BU);
}

} // namespace

class SatRicochetActor : public IKinematicsStepper, public IConstraintSolver, public ISnapshotDigest {
    ActorConfig cfg_;
    int32_t px_q16_;
    int32_t py_q16_;
    int32_t vx_q16_;
    int32_t vy_q16_;
    int32_t aux0_;
    int32_t aux1_;
    int32_t aux2_;

public:
    explicit SatRicochetActor(const ActorConfig& cfg);
    int32_t step_motion(const TickInput& in, uint32_t tick_idx) override;
    void reset_actor(int32_t x0_q16, int32_t y0_q16, int32_t vx0_q16, int32_t vy0_q16) override;
    Vec2Q16 current_position() const override;

    int32_t solve_constraint(int32_t target_x_q16, int32_t target_y_q16, int32_t stiffness_q16) override;
    void apply_boundary_clamp(int32_t bound_q16, int32_t restitution_q16) override;
    uint32_t constraint_status() const override;

    uint32_t commit_frame_digest(uint32_t tick_idx, uint32_t extra_salt) override;
    uint32_t read_accum_hash() const override;

    int32_t vx() const { return vx_q16_; }
    int32_t vy() const { return vy_q16_; }
};

SatRicochetActor::SatRicochetActor(const ActorConfig& cfg)
    : cfg_(cfg), px_q16_(0), py_q16_(0), vx_q16_(0), vy_q16_(0),
      aux0_(0), aux1_(0), aux2_(0) {
    stepper_ticks_ = 0U;
    solver_mask_ = 0U;
    digest_acc_ = cfg.seed_salt ^ kDomainTag;
}

void SatRicochetActor::reset_actor(int32_t x0_q16, int32_t y0_q16, int32_t vx0_q16, int32_t vy0_q16) {
    px_q16_ = x0_q16;
    py_q16_ = y0_q16;
    vx_q16_ = vx0_q16;
    vy_q16_ = vy0_q16;
    aux0_ = 0;
    aux1_ = 0;
    aux2_ = 0;
    stepper_ticks_ = 0U;
    solver_mask_ = 0U;
    digest_acc_ = cfg_.seed_salt ^ kDomainTag;
}

int32_t SatRicochetActor::step_motion(const TickInput& in, uint32_t tick_idx) {
    uint32_t steps = (in.substeps == 0U) ? 1U : (in.substeps > 4U ? 4U : in.substeps);
    uint32_t mode = (static_cast<uint32_t>(in.mode_bits) + tick_idx) & 7U;
    int32_t ux_scaled = static_cast<int32_t>((static_cast<int64_t>(in.ux_q16) * cfg_.gain_q16) >> 16);
    int32_t uy_scaled = static_cast<int32_t>((static_cast<int64_t>(in.uy_q16) * cfg_.gain_q16) >> 16);
    for (uint32_t s = 0U; s < steps; ++s) {
        uint32_t fl = 0U;
        vx_q16_ = reflect_prism_normal_q16(vx_q16_, ux_scaled, cfg_.drag_q16, cfg_.limit_q16, mode, &fl);
        vy_q16_ = reflect_prism_normal_q16(vy_q16_, uy_scaled, cfg_.drag_q16, cfg_.limit_q16, (mode + 3U) & 7U, &fl);
        solver_mask_ |= fl;
        px_q16_ += (vx_q16_ >> 1);
        py_q16_ += (vy_q16_ >> 1);
    }
        int32_t dot = (px_q16_ >> 4) + (py_q16_ >> 4);
        if (dot > (cfg_.bound_q16 >> 3)) {
            aux0_ += 1;
            aux1_ ^= dot;
        }
    stepper_ticks_ += steps;
    return px_q16_ ^ py_q16_;
}

Vec2Q16 SatRicochetActor::current_position() const {
    return Vec2Q16{px_q16_, py_q16_};
}

int32_t SatRicochetActor::solve_constraint(int32_t target_x_q16, int32_t target_y_q16, int32_t stiffness_q16) {
    int32_t ex = target_x_q16 - px_q16_;
    int32_t ey = target_y_q16 - py_q16_;
    int32_t ix = static_cast<int32_t>((static_cast<int64_t>(ex) * stiffness_q16) >> 16);
    int32_t iy = static_cast<int32_t>((static_cast<int64_t>(ey) * stiffness_q16) >> 16);
    int32_t cap = cfg_.limit_q16 >> 1;
    if (ix > cap) { ix = cap; solver_mask_ |= 0x100U; }
    if (ix < -cap) { ix = -cap; solver_mask_ |= 0x100U; }
    if (iy > cap) { iy = cap; solver_mask_ |= 0x200U; }
    if (iy < -cap) { iy = -cap; solver_mask_ |= 0x200U; }
    vx_q16_ += ix;
    vy_q16_ += iy;
    px_q16_ += (ix >> 1);
    py_q16_ += (iy >> 1);
    return ix + iy;
}

void SatRicochetActor::apply_boundary_clamp(int32_t bound_q16, int32_t restitution_q16) {
    if (px_q16_ > bound_q16) {
        px_q16_ = bound_q16;
        vx_q16_ = -static_cast<int32_t>((static_cast<int64_t>(vx_q16_) * restitution_q16) >> 16);
        solver_mask_ |= 0x400U;
    } else if (px_q16_ < -bound_q16) {
        px_q16_ = -bound_q16;
        vx_q16_ = -static_cast<int32_t>((static_cast<int64_t>(vx_q16_) * restitution_q16) >> 16);
        solver_mask_ |= 0x800U;
    }
    if (py_q16_ > bound_q16) {
        py_q16_ = bound_q16;
        vy_q16_ = -static_cast<int32_t>((static_cast<int64_t>(vy_q16_) * restitution_q16) >> 16);
        solver_mask_ |= 0x1000U;
    } else if (py_q16_ < -bound_q16) {
        py_q16_ = -bound_q16;
        vy_q16_ = -static_cast<int32_t>((static_cast<int64_t>(vy_q16_) * restitution_q16) >> 16);
        solver_mask_ |= 0x2000U;
    }
}

uint32_t SatRicochetActor::constraint_status() const {
    return solver_mask_ ^ (static_cast<uint32_t>(aux1_ & 0xFFFF) << 16);
}

uint32_t SatRicochetActor::commit_frame_digest(uint32_t tick_idx, uint32_t extra_salt) {
    uint32_t mix_in = extra_salt ^ (stepper_ticks_ * 0x9E37U) ^ static_cast<uint32_t>(aux0_);
    digest_acc_ = fold_ricochet_tag32(digest_acc_, px_q16_ ^ vx_q16_, py_q16_ ^ vy_q16_, solver_mask_ ^ tick_idx, mix_in);
    return digest_acc_;
}

uint32_t SatRicochetActor::read_accum_hash() const {
    return digest_acc_;
}

__attribute__((noinline)) uint32_t dispatch_sat_ricochet_tick(
    IKinematicsStepper* ks,
    IConstraintSolver* cs,
    ISnapshotDigest* sd,
    const ActorConfig& cfg,
    const TickInput& in,
    uint32_t tick_idx
) {
    ks->step_motion(in, tick_idx);
    if ((in.mode_bits & 0x10U) != 0U) {
        cs->solve_constraint(cfg.anchor_x_q16, cfg.anchor_y_q16, cfg.stiffness_q16);
    }
    cs->apply_boundary_clamp(cfg.bound_q16, 49152);
    return sd->commit_frame_digest(tick_idx, cfg.seed_salt ^ cs->constraint_status());
}

IKinematicsStepper* init_sat_ricochet_actor(
    void* arena_buf,
    uint32_t arena_bytes,
    const ActorConfig* cfg
) {
    if (!arena_buf || !cfg || arena_bytes < sizeof(SatRicochetActor)) {
        return nullptr;
    }
    return new (arena_buf) SatRicochetActor(*cfg);
}

uint32_t simulate_sat_ricochet_rollout(
    const ActorConfig* cfg,
    const TickInput* ticks,
    uint32_t num_ticks,
    FrameSummary* out_summary
) {
    if (!cfg || (!ticks && num_ticks > 0U) || !out_summary) {
        return 0U;
    }
    SatRicochetActor actor(*cfg);
    actor.reset_actor(cfg->anchor_x_q16 >> 2, -(cfg->anchor_y_q16 >> 2), 0, 0);
    uint32_t h = actor.read_accum_hash();
    for (uint32_t t = 0U; t < num_ticks; ++t) {
        h = dispatch_sat_ricochet_tick(&actor, &actor, &actor, *cfg, ticks[t], t);
    }
    Vec2Q16 pos = actor.current_position();
    out_summary->final_x_q16 = pos.x_q16;
    out_summary->final_y_q16 = pos.y_q16;
    out_summary->final_vx_q16 = actor.vx();
    out_summary->final_vy_q16 = actor.vy();
    out_summary->status_mask = actor.constraint_status();
    out_summary->snapshot_hash = h;
    return h;
}
