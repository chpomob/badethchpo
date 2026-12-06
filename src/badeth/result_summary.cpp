/*
 * SPDX-License-Identifier: MIT
 */

#include "result_summary.h"

#include <cctype>

namespace badeth {
namespace {

bool contains(const std::string& text, const std::string& needle) {
    return text.find(needle) != std::string::npos;
}

} // namespace

std::string summarize_results(const std::vector<std::string>& logs) {
    int vulnerable = 0;
    int served = 0;
    std::string final_line;

    // Scan newest first: the last "done," line is the authoritative bilan.
    for (auto it = logs.rbegin(); it != logs.rend(); ++it) {
        const std::string& line = *it;
        if (contains(line, "VULNERABLE")) {
            vulnerable++;
        }
        if (contains(line, "OFFER ") || contains(line, "ACK ")) {
            served++;
        }
        if (final_line.empty() && contains(line, "done,")) {
            // Strip the leading "attack-id: " prefix for display.
            const size_t colon = line.find(':');
            final_line = colon == std::string::npos ? line : line.substr(colon + 1);
            size_t start = 0;
            while (start < final_line.size() &&
                   (final_line[start] == ' ' || final_line[start] == '\t')) {
                start++;
            }
            final_line = final_line.substr(start);
            // Stop scanning once we have the bilan; counts above already ran
            // over the full log.
        }
    }

    if (final_line.empty() && vulnerable == 0 && served == 0) {
        return {};
    }

    std::string summary;
    if (!final_line.empty()) {
        summary = "Bilan: " + final_line;
    }
    if (vulnerable > 0) {
        if (!summary.empty()) {
            summary += " | ";
        }
        summary += std::to_string(vulnerable) + " verdicts VULNERABLE";
    }
    if (served > 0) {
        if (!summary.empty()) {
            summary += " | ";
        }
        summary += std::to_string(served) + " echanges DHCP";
    }
    return summary;
}

} // namespace badeth