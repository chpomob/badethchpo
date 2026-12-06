/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "base_screen.h"

#include <string>

namespace screen {

// Detail page: what the selected attack does, its impact, prerequisites.
class DetailScreen : public BaseScreen {
public:
    DetailScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets);
    ~DetailScreen() override;

protected:
    void build_content(lv_obj_t* content) override;

private:
    static void refresh_timer_static_cb(lv_timer_t* timer);
    void refresh_cb(lv_timer_t* timer);
    void render_attack();

    lv_obj_t* body_container_ = nullptr;
    lv_timer_t* refresh_timer_ = nullptr;
    std::string last_rendered_id_;
};

} // namespace screen