/*
 * SPDX-License-Identifier: MIT
 *
 * Detail page: explains the selected attack in plain language — what it
 * does, what the user gains (impact), and what the target needs. Re-renders
 * only when the selection changes.
 */

#include "detail_screen.h"

#include "attack.h"
#include "attack_engine.h"
#include "asset_manager.h"
#include "bindings.h"
#include "theme.h"

namespace screen {
namespace {

const badeth::AttackInfo* find_selected_attack() {
    const std::string selected = badeth::AttackEngine::instance().selected_attack();
    for (const auto& attack : badeth::all_attacks()) {
        if (attack.id == selected) {
            return &attack;
        }
    }
    return nullptr;
}

} // namespace

DetailScreen::DetailScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseScreen(view_model, assets) {
    init();
}

DetailScreen::~DetailScreen() {
    if (refresh_timer_) {
        lv_timer_del(refresh_timer_);
    }
}

void DetailScreen::build_content(lv_obj_t* content) {
    lv_obj_set_style_pad_all(content, 3, 0);

    body_container_ = lv_obj_create(content);
    lv_obj_remove_style_all(body_container_);
    lv_obj_set_size(body_container_, LV_PCT(100), LV_PCT(100));
    lv_obj_set_flex_flow(body_container_, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(body_container_, 2, 0);

    refresh_timer_ = lv_timer_create(refresh_timer_static_cb, 400, this);
}

void DetailScreen::refresh_timer_static_cb(lv_timer_t* timer) {
    auto* self = static_cast<DetailScreen*>(lv_timer_get_user_data(timer));
    if (self) {
        self->refresh_cb(timer);
    }
}

void DetailScreen::refresh_cb(lv_timer_t*) {
    const auto* attack = find_selected_attack();
    const std::string id = attack ? attack->id : std::string();
    if (id != last_rendered_id_) {
        render_attack();
    }
}

void DetailScreen::render_attack() {
    last_rendered_id_ = find_selected_attack() ? find_selected_attack()->id : std::string();
    lv_obj_clean(body_container_);

    const bool dark = lv_subject_get_int(view_model().dark_mode_subject()) != 0;
    const auto colors = view::palette(dark);
    const lv_font_t* title_font = assets().load_standard_font(14);
    const lv_font_t* body_font = assets().load_standard_font(11, app::StandardFontWeight::Regular);
    if (!title_font) {
        title_font = &lv_font_montserrat_14;
    }
    if (!body_font) {
        body_font = &lv_font_montserrat_12;
    }

    const auto add_section = [&](const char* title, const char* body, lv_color_t title_color) {
        auto* title_label = lv_label_create(body_container_);
        lv_label_set_text(title_label, title);
        lv_obj_set_style_text_font(title_label, title_font, 0);
        lv_obj_set_style_text_color(title_label, title_color, 0);

        auto* body_label = lv_label_create(body_container_);
        lv_label_set_text(body_label, body && body[0] ? body : "-");
        lv_label_set_long_mode(body_label, LV_LABEL_LONG_WRAP);
        lv_obj_set_width(body_label, LV_PCT(100));
        lv_obj_set_style_text_font(body_label, body_font, 0);
        lv_obj_set_style_text_color(body_label, colors.text, 0);
    };

    const auto* attack = find_selected_attack();
    if (!attack) {
        add_section("Aucune attaque", "Selectionnez-en une avec Z/C.", colors.text);
        return;
    }

    // Title line: name + category/CVE badge.
    auto* title = lv_label_create(body_container_);
    std::string title_text = attack->name;
    if (attack->cve && attack->cve[0] != '\0') {
        title_text += std::string("  [") + attack->cve + "]";
    }
    lv_label_set_text(title, title_text.c_str());
    lv_label_set_long_mode(title, LV_LABEL_LONG_DOT);
    lv_obj_set_width(title, LV_PCT(100));
    lv_obj_set_style_text_font(title, title_font, 0);
    lv_obj_set_style_text_color(title, colors.primary, 0);

    add_section("Ce qu'elle fait", attack->detail, colors.text_disabled);
    add_section("Impact", attack->impact, colors.success);
    add_section("Prerequis", attack->requires, colors.text_disabled);
}

} // namespace screen