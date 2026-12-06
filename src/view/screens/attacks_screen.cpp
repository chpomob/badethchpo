/*
 * SPDX-License-Identifier: MIT
 *
 * Menu page: the attack list. One selected row, colored link status on top,
 * key legend on the bottom. Deliberately minimal — details live on the
 * Detail page.
 */

#include "attacks_screen.h"

#include "attack.h"
#include "attack_engine.h"
#include "asset_manager.h"
#include "bindings.h"
#include "theme.h"

namespace screen {
namespace {

constexpr int kRowHeight = 18;

int find_attack_index(const std::string& id) {
    const auto& attacks = badeth::all_attacks();
    for (size_t i = 0; i < attacks.size(); ++i) {
        if (id == attacks[i].id) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

} // namespace

AttacksScreen::AttacksScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseScreen(view_model, assets) {
    init();
}

AttacksScreen::~AttacksScreen() {
    if (refresh_timer_) {
        lv_timer_del(refresh_timer_);
    }
}

void AttacksScreen::build_content(lv_obj_t* content) {
    lv_obj_set_style_pad_all(content, 2, 0);
    lv_obj_set_flex_flow(content, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(content, 1, 0);

    // Link status header.
    status_label_ = lv_label_create(content);
    lv_label_set_text(status_label_, "Lien: scan...");
    const lv_font_t* status_font = assets().load_standard_font(12);
    lv_obj_set_style_text_font(status_label_, status_font ? status_font : &lv_font_montserrat_12, 0);
    lv_label_set_long_mode(status_label_, LV_LABEL_LONG_DOT);
    lv_obj_set_width(status_label_, LV_PCT(100));
    reactive::bind_theme(status_label_, view_model().dark_mode_subject(), reactive::ThemeRole::Text);

    // Attack list.
    list_container_ = lv_obj_create(content);
    lv_obj_remove_style_all(list_container_);
    lv_obj_set_size(list_container_, LV_PCT(100), LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(list_container_, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(list_container_, 0, 0);
    lv_obj_set_scrollbar_mode(list_container_, LV_SCROLLBAR_MODE_OFF);

    // Key legend.
    auto* hint = lv_label_create(content);
    lv_label_set_text(hint, "Z/C:choisir   5:lancer   8:details");
    const lv_font_t* hint_font = assets().load_standard_font(11, app::StandardFontWeight::Regular);
    lv_obj_set_style_text_font(hint, hint_font ? hint_font : &lv_font_montserrat_12, 0);
    reactive::bind_theme(hint, view_model().dark_mode_subject(), reactive::ThemeRole::Text);

    render_list();
    refresh_timer_ = lv_timer_create(refresh_timer_static_cb, 400, this);
}

void AttacksScreen::render_list() {
    const auto& attacks = badeth::all_attacks();
    const int selected = find_attack_index(badeth::AttackEngine::instance().selected_attack());
    last_selected_index_ = selected;

    lv_obj_clean(list_container_);
    const lv_font_t* row_font = assets().load_standard_font(12);
    for (size_t i = 0; i < attacks.size(); ++i) {
        auto* row = lv_obj_create(list_container_);
        lv_obj_remove_style_all(row);
        lv_obj_set_size(row, LV_PCT(100), kRowHeight);
        lv_obj_clear_flag(row, LV_OBJ_FLAG_SCROLLABLE);

        auto* label = lv_label_create(row);
        const bool is_selected = static_cast<int>(i) == selected;
        std::string text;
        text += is_selected ? "> " : "  ";
        text += attacks[i].name;
        lv_label_set_text(label, text.c_str());
        lv_label_set_long_mode(label, LV_LABEL_LONG_CLIP);
        lv_obj_set_width(label, LV_PCT(100));
        lv_obj_set_style_text_font(label, row_font ? row_font : &lv_font_montserrat_12, 0);

        const bool dark = lv_subject_get_int(view_model().dark_mode_subject()) != 0;
        const auto colors = view::palette(dark);
        lv_obj_set_style_text_color(label, is_selected ? colors.primary : colors.text, 0);
    }

    if (selected >= 0) {
        lv_obj_scroll_to_y(list_container_, selected * kRowHeight, LV_ANIM_OFF);
    }
}

void AttacksScreen::refresh_timer_static_cb(lv_timer_t* timer) {
    auto* self = static_cast<AttacksScreen*>(lv_timer_get_user_data(timer));
    if (self) {
        self->refresh_cb(timer);
    }
}

void AttacksScreen::refresh_cb(lv_timer_t*) {
    const auto snapshot = badeth::AttackEngine::instance().snapshot();

    const int selected = find_attack_index(snapshot.selected_id);
    if (selected != last_selected_index_) {
        render_list();
    }

    const bool have_interface = !snapshot.interface_name.empty();
    if (have_interface != last_have_interface_ || snapshot.link_up != last_link_up_) {
        last_have_interface_ = have_interface;
        last_link_up_ = snapshot.link_up;
        const bool dark = lv_subject_get_int(view_model().dark_mode_subject()) != 0;
        const auto colors = view::palette(dark);
        if (!have_interface) {
            lv_label_set_text(status_label_, "Lien: recherche du cable...");
            lv_obj_set_style_text_color(status_label_, colors.text, 0);
        }
        else if (snapshot.link_up) {
            lv_label_set_text_fmt(status_label_, "Lien: branche (%s)", snapshot.interface_name.c_str());
            lv_obj_set_style_text_color(status_label_, colors.success, 0);
        }
        else {
            lv_label_set_text(status_label_, "Lien: cable debranche");
            lv_obj_set_style_text_color(status_label_, colors.error, 0);
        }
    }
}

} // namespace screen