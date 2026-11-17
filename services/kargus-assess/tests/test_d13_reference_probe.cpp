// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Test-only adapter for the independent D13 exact reference.
#include "kargus/assess/independence.hpp"

#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <limits>
#include <string_view>
#include <utility>
#include <vector>

namespace {

bool parse_size(std::string_view text, std::size_t& value) {
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    return result.ec == std::errc{} && result.ptr == end;
}

bool parse_number(const char* text, double& value) {
    char* end = nullptr;
    errno = 0;
    value = std::strtod(text, &end);
    return end != text && *end == '\0' && errno == 0 && std::isfinite(value);
}

int invalid_input() {
    std::cerr << "Usage (test-only): d13_reference_probe dense N WEIGHTS MATRIX\n"
                 "               d13_reference_probe sparse N BUDGET K WEIGHTS PAIR_TRIPLES\n";
    return 2;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) return invalid_input();
    const std::string_view mode = argv[1];
    std::size_t n = 0;
    if (!parse_size(argv[2], n) || n > 16) return invalid_input();

    const bool sparse = mode == "sparse";
    std::size_t budget = 0;
    std::size_t pairs = 0;
    std::size_t next = 3;
    if (sparse) {
        if (argc < 5 || !parse_size(argv[3], budget) || !parse_size(argv[4], pairs) ||
            pairs > 120 || budget > 120) return invalid_input();
        next = 5;
    } else if (mode != "dense") {
        return invalid_input();
    }
    if (static_cast<std::size_t>(argc) != next + n + (sparse ? 3 * pairs : n * n)) {
        return invalid_input();
    }

    std::vector<double> weights(n);
    for (double& value : weights) {
        if (!parse_number(argv[next++], value)) return invalid_input();
    }

    const kargus::assess::CandidateIndependenceModel model;
    double result = 0.0;
    if (sparse) {
        std::vector<std::pair<std::pair<std::size_t, std::size_t>, double>> bounds;
        bounds.reserve(pairs);
        for (std::size_t pair = 0; pair < pairs; ++pair) {
            std::size_t left = 0;
            std::size_t right = 0;
            double upper = 0.0;
            if (!parse_size(argv[next++], left) || !parse_size(argv[next++], right) ||
                !parse_number(argv[next++], upper)) return invalid_input();
            bounds.push_back({{left, right}, upper});
        }
        result = model.compute_sparse_n_eff_low(weights, bounds, budget);
    } else {
        std::vector<double> matrix(n * n);
        for (double& value : matrix) {
            if (!parse_number(argv[next++], value)) return invalid_input();
        }
        result = model.compute_continuous_n_eff(weights, matrix);
    }
    if (!std::isfinite(result)) return 1;
    std::cout << std::setprecision(std::numeric_limits<double>::max_digits10) << result << '\n';
}
