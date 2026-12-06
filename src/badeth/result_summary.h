/*
 * SPDX-License-Identifier: MIT
 *
 * Turns raw engine logs into a short human-readable digest for the result
 * screen. Pure function, unit-tested.
 */

#pragma once

#include <string>
#include <vector>

namespace badeth {

// Returns "" when there is nothing to report yet.
std::string summarize_results(const std::vector<std::string>& logs);

} // namespace badeth