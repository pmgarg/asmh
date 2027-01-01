// numlib: the median and the mean of a list of numbers.
#pragma once
#include <vector>

namespace numlib {
double mean(const std::vector<double>& xs);     // throws std::invalid_argument when xs is empty
double median(std::vector<double> xs);          // throws std::invalid_argument when xs is empty
}
