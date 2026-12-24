// numlib: a small numerical C++ library (sample LIBRARY product of the ASMH test-host product validation tests).
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace numlib {
struct Summary { std::size_t count; double mean; double min; double max; };
const char* version();
double mean(const std::vector<double>& xs);                     // throws std::invalid_argument when xs is empty
double median(std::vector<double> xs);                          // throws std::invalid_argument when xs is empty
double percentile(const std::vector<double>& xs, double p);     // p in [0, 1], linear interpolation; throws std::invalid_argument
std::int64_t count_above(const std::vector<double>& xs, double threshold);
std::string format_fixed(double x, std::int64_t digits);        // digits in [0, 12]; throws std::out_of_range otherwise
std::vector<double> cumulative(const std::vector<double>& xs);  // running sums
Summary summarise(const std::vector<double>& xs);              // throws std::invalid_argument when xs is empty
}
