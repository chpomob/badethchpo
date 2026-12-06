/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "base_screen.h"

namespace screen {

// Result page: big colored status, attack recap, bilan, recent events.
class ResultScreen : public BaseScreen {
public:
    ResultScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets);
    ~ResultScreen() override;

protected:
    void build_content(lv_obj_t* content) override;

private:
    static void refresh_timer_static_cb(lv_timer_t* timer);
    void refresh_cb(lv_timer_t* timer);

    lv_obj_t* status_label_ = nullptr;
    lv_obj_t* recap_label_ = nullptr;
    lv_obj_t* events_label_ = nullptr;
    lv_timer_t* refresh_timer_ = nullptr;
};

} // namespace screen