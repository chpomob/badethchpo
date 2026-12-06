/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "base_screen.h"

namespace screen {

// Menu page: pick an attack. Clean list + colored link status.
class AttacksScreen : public BaseScreen {
public:
    AttacksScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets);
    ~AttacksScreen() override;

protected:
    void build_content(lv_obj_t* content) override;

private:
    static void refresh_timer_static_cb(lv_timer_t* timer);
    void refresh_cb(lv_timer_t* timer);
    void render_list();

    lv_obj_t* status_label_ = nullptr;
    lv_obj_t* list_container_ = nullptr;
    lv_timer_t* refresh_timer_ = nullptr;
    int last_selected_index_ = -1;
    bool last_link_up_ = false;
    bool last_have_interface_ = false;
};

} // namespace screen