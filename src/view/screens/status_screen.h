/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "base_screen.h"

namespace screen {

class StatusScreen : public BaseScreen {
public:
    StatusScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets);
    ~StatusScreen() override;

protected:
    void build_content(lv_obj_t* content) override;

private:
    static void refresh_timer_static_cb(lv_timer_t* timer);
    void refresh_cb(lv_timer_t* timer);

    lv_obj_t* info_label_ = nullptr;
    lv_obj_t* log_container_ = nullptr;
    lv_timer_t* refresh_timer_ = nullptr;
    size_t last_log_count_ = 0;
};

} // namespace screen