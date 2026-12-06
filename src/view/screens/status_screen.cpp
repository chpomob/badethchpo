/*
 * SPDX-License-Identifier: MIT
 *
 * Result page: the "what is happening" screen. One big colored status line,
 * a plain-language recap of the selected attack, an optional bilan digest,
 * and the last few events. Everything a non-expert needs, no raw-log walls.
 */

#include "status_screen.h"

#include "attack.h"
#include "attack_engine.h"
#include "asset_manager.h"
#include "bindings.h"
#include "result_summary.h"
#include "theme.h"

#include <algorithm>

namespace screen {
namespace {

const badeth::AttackInfo* find_attack(const std::string& id) {
    for (const auto& attack : badeth::all_attacks()) {
        if (attack.id == id) {
            return &attack;
        }
    }
    return nullptr;
}

} // namespace

ResultScreen::ResultScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseScreen(view_model, assets) {
    init();
}

ResultScreen::~ResultScreen() {
    if (refresh_timer_) {
        lv_timer_del(refresh_timer_);
    }
}

void ResultScreen::build_content(lv_obj_t* content) {
    lv_obj_set_style_pad_all(content, 3, 0);
    lv_obj_set_flex_flow(content, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(content, 2, 0);

    const lv_font_t* status_font = assets().load_standard_font(14);
    status_label_ = lv_label_create(content);
    lv_label_set_text(status_label_, "...");
    lv_obj_set_style_text_font(status_label_, status_font ? status_font : &lv_font_montserrat_14, 0);
    lv_label_set_long_mode(status_label_, LV_LABEL_LONG_DOT);
    lv_obj_set_width(status_label_, LV_PCT(100));

    const lv_font_t* recap_font = assets().load_standard_font(11, app::StandardFontWeight::Regular);
    recap_label_ = lv_label_create(content);
    lv_label_set_text(recap_label_, "");
    lv_label_set_long_mode(recap_label_, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(recap_label_, LV_PCT(100));
    lv_obj_set_style_text_font(recap_label_, recap_font ? recap_font : &lv_font_montserrat_12, 0);
    reactive::bind_theme(recap_label_, view_model().dark_mode_subject(), reactive::ThemeRole::Text);

    events_label_ = lv_label_create(content);
    lv_label_set_text(events_label_, "");
    lv_label_set_long_mode(events_label_, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(events_label_, LV_PCT(100));
    lv_obj_set_style_text_font(events_label_, recap_font ? recap_font : &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_color(events_label_,
                                view::palette(lv_subject_get_int(view_model().dark_mode_subject()) != 0)
                                    .text_disabled,
                                0);

    refresh_timer_ = lv_timer_create(refresh_timer_static_cb, 400, this);
}

void ResultScreen::refresh_timer_static_cb(lv_timer_t* timer) {
    auto* self = static_cast<ResultScreen*>(lv_timer_get_user_data(timer));
    if (self) {
        self->refresh_cb(timer);
    }
}

void ResultScreen::refresh_cb(lv_timer_t*) {
    const auto snapshot = badeth::AttackEngine::instance().snapshot();
    const bool dark = lv_subject_get_int(view_model().dark_mode_subject()) != 0;
    const auto colors = view::palette(dark);

    // --- Big status line -------------------------------------------------
    std::string status;
    lv_color_t status_color = colors.text;
    if (snapshot.interface_name.empty()) {
        status = "... recherche du cable ...";
    }
    else if (!snapshot.link_up) {
        status = "CABLE DEBRANCHE";
        status_color = colors.error;
    }
    else if (snapshot.run_state == badeth::AttackRunState::Running) {
        status = "ATTAQUE EN COURS";
        status_color = colors.success;
    }
    else if (snapshot.auto_deploy) {
        status = "EN ATTENTE";
        status_color = colors.text;
    }
    else {
        status = "EN ATTENTE (auto off)";
        status_color = colors.text;
    }
    lv_label_set_text(status_label_, status.c_str());
    lv_obj_set_style_text_color(status_label_, status_color, 0);

    // --- Recap: what the selected attack does + current guidance ----------
    std::string recap;
    const auto* attack = find_attack(snapshot.selected_id);
    if (attack) {
        recap = std::string(attack->name) + " - ";
        recap += attack->impact && attack->impact[0] ? attack->impact : attack->description;
    }
    if (snapshot.link_up && snapshot.run_state != badeth::AttackRunState::Running) {
        recap += snapshot.auto_deploy ? "\nBranchement detected: deploiement auto."
                                      : "\nAppuyez sur 5 pour lancer.";
    }
    else if (!snapshot.link_up && !snapshot.interface_name.empty()) {
        recap += "\nBranchez le RJ45 pour deployer.";
    }
    const std::string summary = badeth::summarize_results(snapshot.logs);
    if (!summary.empty()) {
        recap += "\n" + summary;
    }
    lv_label_set_text(recap_label_, recap.c_str());

    // --- Last events (max 5, newest last) ---------------------------------
    std::string events = "Derniers evenements:";
    const auto& logs = snapshot.logs;
    const size_t start = logs.size() > 5 ? logs.size() - 5 : 0;
    for (size_t i = start; i < logs.size(); ++i) {
        events += "\n- " + logs[i];
    }
    lv_label_set_text(events_label_, events.c_str());
}

} // namespace screen