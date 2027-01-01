#include "numlib/numlib.hpp"

#include <algorithm>
#include <stdexcept>

namespace numlib {
double mean(const std::vector<double>& xs) {
  if (xs.empty()) throw std::invalid_argument("mean of an empty sequence");
  double s = xs[0];
  for (std::size_t i = 1; i < xs.size(); ++i) s += xs[i];
  return s / static_cast<double>(xs.size());
}

double median(std::vector<double> xs) {
  if (xs.empty()) throw std::invalid_argument("median of an empty sequence");
  std::sort(xs.begin(), xs.end());
  std::size_t n = xs.size();
  return n % 2 ? xs[n / 2] : (xs[n / 2 - 1] + xs[n / 2]) / 2.0;
}
}  // namespace numlib
