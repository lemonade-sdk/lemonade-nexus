#pragma once

/// Whether this server holds the permission tree.
///
/// Only current Tier 1 members hold the tree. A Tier 2 server is a pure proxy
/// of end-to-end encrypted data and connections: it does not store,
/// replicate, read, write, redirect, or forward the tree, does not serve the
/// tree API, and does not terminate or vouch for a client tree session.
///
/// The role follows finalized epoch membership, never local configuration:
///   - Member: the server loads the tree and starts the tree services.
///   - Candidate: the finalized plan seats the server next. It copies the tree
///     and serves nothing, so it holds the whole tree when its epoch begins.
///   - NonMember: the server stops them and deletes its tree files once a
///     quorum of members holds the whole tree. Finalized state names the
///     current epoch, so a server that is a non-member now has seen its last
///     epoch as a member end.
///   - Unknown (before Epoch 1 activates, or before the persisted epoch state
///     verifies): the server holds no tree role and serves no tree, but it
///     deletes nothing. Unknown is not evidence that the server left Tier 1.
///
/// The owner calls update() from one thread (the io thread). holds_tree() is
/// safe from any thread.

#include <atomic>
#include <cstdint>
#include <functional>
#include <string_view>

namespace nexus::tree {

/// What finalized epoch membership says about this server.
enum class MembershipView : uint8_t {
    Unknown,
    Member,
    NonMember,
    /// Not a member of the current epoch, and named by the finalized plan for
    /// the next one.
    Candidate,
};

enum class TreeRoleState : uint8_t {
    /// No finalized membership seen yet: no tree, nothing deleted.
    Pending,
    /// A current Tier 1 member: the tree is loaded and served.
    Tier1,
    /// Not a current Tier 1 member: no tree is served. The files are deleted
    /// as soon as Hooks::may_purge allows it.
    Tier2,
    /// Named for the next epoch: the tree is being copied and not served.
    Copying,
};

[[nodiscard]] std::string_view tree_role_state_name(TreeRoleState state);

class TreeRole {
public:
    struct Hooks {
        /// Load the tree and start the tree services. Return false to stay
        /// out of Tier 1 and try again on the next update.
        std::function<bool()> enter;
        /// Stop the tree services and drop the tree from memory. Called
        /// after holds_tree() already reports false, so no new request passes
        /// the gate while the services stop. Called on every move to Tier2,
        /// also from Pending, so it must be safe when nothing was started.
        std::function<void()> leave;
        /// Delete the tree files (best-effort overwrite, then remove).
        std::function<void()> purge;
        /// Open the tree to copy it, without serving it. Return false to try
        /// again on the next update. Unset copies nothing before the seat.
        std::function<bool()> prepare = {};
        /// Whether enough members hold the whole tree, so this server's copy
        /// is not needed any more. Asked again on every update until it says
        /// yes. Unset deletes at once.
        std::function<bool()> may_purge = {};
    };

    explicit TreeRole(Hooks hooks);

    TreeRole(const TreeRole&) = delete;
    TreeRole& operator=(const TreeRole&) = delete;

    /// Applies the latest membership view. `files_ready` is false while the
    /// data key is locked; the tree cannot load then, so the server does not
    /// enter Tier 1 until a later update. Leaving and deleting never wait for
    /// the data key. Call from one thread only.
    void update(MembershipView view, bool files_ready);

    /// True only in Tier1. Thread-safe.
    [[nodiscard]] bool holds_tree() const noexcept {
        return state_.load(std::memory_order_acquire) == TreeRoleState::Tier1;
    }

    [[nodiscard]] TreeRoleState state() const noexcept {
        return state_.load(std::memory_order_acquire);
    }

private:
    Hooks hooks_;
    void purge_when_allowed();

    std::atomic<TreeRoleState> state_{TreeRoleState::Pending};
    bool purge_due_{false};
};

}  // namespace nexus::tree
