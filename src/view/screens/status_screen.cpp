/*
 * SPDX-License-Identifier: MIT
 */

#include "status_screen.h"

#include "attack.h"
#include "attack_engine.h"
#include "asset_manager.h"
#include "bindings.h"
#include "theme.h"

#include <ifaddrs.h>
#include <arpa/inet.h>
#include <cstring>

namespace screen {
namespace {

std::string interface_ipv4(const std::string& interface_name) {
    if (interface_name.empty()) {
        return {};
    }
    ifaddrs* addresses = nullptr;
    if (getifaddrs(&addresses) != 0) {
        return {};
    }
    std::string result;
    for (auto* address = addresses; address && !result.empty() == false; address = address->ifa_next) {
        if (!address->ifa_addr || address->ifa_addr->sa_family != AF_INET) {
            continue;
        }
        if (interface_name != address->ifa_name) {
            continue;
        }
        char buffer[INET_ADDRSTRLEN] = {0};
        auto* sin = reinterpret_cast<sockaddr_in*>(address->ifa_addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, buffer, sizeof(buffer))) {
            result = buffer;
        }
    }
    freeifaddrs(addresses);
    return result;
}

} // namespace

StatusScreen::StatusScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseScreen(view_model, assets) {
    init();
}

StatusScreen::~StatusScreen() {
    if (refresh_timer_) {
        lv_timer_del(refresh_timer_);
    }
}

void StatusScreen::build_content(lv_obj_t* content) {
    lv_obj_set_style_pad_all(content, 2, 0);
    lv_obj_set_flex_flow(content, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(content, 1, 0);

    info_label_ = lv_label_create(content);
    lv_label_set_text(info_label_, "BadEth");
    const lv_font_t* info_font = assets().load_standard_font(12);
    lv_obj_set_style_text_font(info_label_, info_font ? info_font : &lv_font_montserrat_12, 0);
    lv_label_set_long_mode(info_label_, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(info_label_, LV_PCT(100));
    reactive::bind_theme(info_label_, view_model().dark_mode_subject(), reactive::ThemeRole::Text);

    log_container_ = lv_obj_create(content);
    lv_obj_remove_style_all(log_container_);
    lv_obj_set_size(log_container_, LV_PCT(100), LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(log_container_, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(log_container_, 0, 0);
    lv_obj_set_scrollbar_mode(log_container_, LV_SCROLLBAR_MODE_OFF);

    refresh_timer_ = lv_timer_create(refresh_timer_static_cb, 400, this);
}

void StatusScreen::refresh_timer_static_cb(lv_timer_t* timer) {
    auto* self = static_cast<StatusScreen*>(lv_timer_get_user_data(timer));
    if (self) {
        self->refresh_cb(timer);
    }
}

void StatusScreen::refresh_cb(lv_timer_t*) {
    const auto snapshot = badeth::AttackEngine::instance().snapshot();

    std::string info;
    if (snapshot.interface_name.empty()) {
        info = "Lien: scan en cours...";
    }
    else {
        info = std::string("Lien: ") + (snapshot.link_up ? "UP" : "DOWN") + " (" + snapshot.interface_name;
        const std::string ipv4 = interface_ipv4(snapshot.interface_name);
        if (!ipv4.empty()) {
            info += " " + ipv4;
        }
        info += ")";
    }
    info += "\n";

    const auto& attacks = badeth::all_attacks();
    for (const auto& attack : attacks) {
        if (snapshot.selected_id == attack.id) {
            info += std::string("Attaque: ") + attack.name;
            if (attack.cve && attack.cve[0] != '\0') {
                info += std::string(" (") + attack.cve + ")";
            }
            info += snapshot.run_state == badeth::AttackRunState::Running ? " [RUN]" : " [IDLE]";
            break;
        }
    }
    info += snapshot.auto_deploy ? "\nAuto-deploy: ON" : "\nAuto-deploy: OFF";
    lv_label_set_text(info_label_, info.c_str());

    // Append only new log lines; keep the view pinned to the bottom.
    if (snapshot.logs.size() != last_log_count_) {
        last_log_count_ = snapshot.logs.size();
        lv_obj_clean(log_container_);
        const lv_font_t* log_font = assets().load_standard_font(11, app::StandardFontWeight::Regular);
        const bool dark = lv_subject_get_int(view_model().dark_mode_subject()) != 0;
        const auto colors = view::palette(dark);
        for (const auto& line : snapshot.logs) {
            auto* label = lv_label_create(log_container_);
            lv_label_set_text(label, line.c_str());
            lv_label_set_long_mode(label, LV_LABEL_LONG_CLIP);
            lv_obj_set_width(label, LV_PCT(100));
            lv_obj_set_style_text_font(label, log_font ? log_font : &lv_font_montserrat_12, 0);
            lv_obj_set_style_text_color(label, colors.text, 0);
        }
        lv_obj_scroll_to_y(log_container_, LV_COORD_MAX, LV_ANIM_OFF);
    }
}

} // namespace screen