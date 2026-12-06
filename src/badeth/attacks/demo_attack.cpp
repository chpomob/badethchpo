/*
 * SPDX-License-Identifier: MIT
 */

#include "demo_attack.h"

#include <string>

namespace badeth {

const AttackInfo& demo_attack_info() {
    static const AttackInfo info = [] {
        AttackInfo constructed;
        constructed.id = "demo";
        constructed.name = "Demo sentinel";
        constructed.description = "Valide le moteur: heartbeat + etat du lien (pas une attaque)";
        constructed.impact = "Montre que le moteur deploie et arrete les attaques correctement.";
        constructed.detail = "Attaque de demonstration: un battement de coeur par seconde prouve que "
                             "l'attaque tourne, et s'arrete proprement au debranchement.";
        constructed.cve = "";
        constructed.category = AttackCategory::Infra;
        constructed.requires = "aucune";
        constructed.default_attack = false;
        return constructed;
    }();
    return info;
}

class DemoAttack : public Attack {
public:
    const AttackInfo& info() const override { return demo_attack_info(); }

    void run(AttackContext& context) override {
        context.log("demo deployed on " + context.interface_name());
        for (int tick = 1; !context.cancelled(); ++tick) {
            context.log("heartbeat #" + std::to_string(tick) + " link=" + context.interface_name());
            if (!context.sleep_ms(1000)) {
                break;
            }
        }
        context.log("demo stopped");
    }
};

std::unique_ptr<Attack> create_demo_attack() {
    return std::make_unique<DemoAttack>();
}

} // namespace badeth