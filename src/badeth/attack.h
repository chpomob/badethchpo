/*
 * SPDX-License-Identifier: MIT
 *
 * BadEth attack framework: one header, one registry.
 */

#pragma once

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace badeth {

enum class AttackCategory {
    Infra, // layer-2 infrastructure attacks (no CVE needed)
    Cve,   // recent-CVE based attacks
};

struct AttackInfo {
    const char* id;
    const char* name;        // short display name
    const char* description; // one-liner for lists
    const char* impact;      // what the user gains, plain language
    const char* detail;      // how it works, plain language
    const char* cve;         // "" when not CVE-based
    AttackCategory category;
    const char* requires;    // what the target/network must provide
    bool default_attack;     // auto-deployed on link-up when true and nothing selected
};

// Passed to Attack::run on the worker thread.
class AttackContext {
public:
    AttackContext(std::string interface_name,
                  std::function<void(std::string)> log,
                  std::function<bool()> cancelled);

    const std::string& interface_name() const { return interface_name_; }
    const std::string& ipv4() const { return ipv4_; }
    void set_ipv4(std::string ipv4) { ipv4_ = std::move(ipv4); }

    void log(std::string line) const;
    bool cancelled() const { return cancelled_ ? cancelled_() : false; }
    // Sleeps in small slices; returns false as soon as cancellation is requested.
    bool sleep_ms(int milliseconds) const;

private:
    std::string interface_name_;
    std::string ipv4_;
    std::function<void(std::string)> log_;
    std::function<bool()> cancelled_;
};

class Attack {
public:
    virtual ~Attack() = default;
    virtual const AttackInfo& info() const = 0;
    // Blocks until done or cancelled.
    virtual void run(AttackContext& context) = 0;
};

using AttackFactory = std::unique_ptr<Attack> (*)();

// One registry row: metadata + factory.
struct AttackEntry {
    AttackInfo info;
    AttackFactory factory;
};

// All registered attacks, in registry order.
const std::vector<AttackInfo>& all_attacks();
// Creates the attack with the given id, or nullptr.
std::unique_ptr<Attack> create_attack(const std::string& id);
// Id of the attack marked default_attack, or "" .
std::string default_attack_id();

} // namespace badeth