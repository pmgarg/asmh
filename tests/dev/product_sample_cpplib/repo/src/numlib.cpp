#include "numlib/numlib.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <stdexcept>

namespace numlib {
const char* version() { return "numlib 1.2.0"; }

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

double percentile(const std::vector<double>& xs, double p) {
  if (xs.empty()) throw std::invalid_argument("percentile of an empty sequence");
  if (!(p >= 0.0 && p <= 1.0)) throw std::invalid_argument("percentile rank outside [0, 1]");
  std::vector<double> v(xs);
  std::sort(v.begin(), v.end());
  double pos = p * static_cast<double>(v.size() - 1);
  std::size_t lo = static_cast<std::size_t>(std::floor(pos));
  std::size_t hi = std::min(lo + 1, v.size() - 1);
  double frac = pos - static_cast<double>(lo);
  return v[lo] + (v[hi] - v[lo]) * frac;
}

std::int64_t count_above(const std::vector<double>& xs, double threshold) {
  return static_cast<std::int64_t>(std::count_if(xs.begin(), xs.end(), [&](double x) { return x > threshold; }));
}

std::string format_fixed(double x, std::int64_t digits) {
  if (digits < 0 || digits > 12) throw std::out_of_range("digits outside [0, 12]");
  char b[64];
  std::snprintf(b, sizeof b, "%.*f", static_cast<int>(digits), x);
  return b;
}

std::vector<double> cumulative(const std::vector<double>& xs) {
  std::vector<double> out;
  double s = 0;
  for (double x : xs) out.push_back(s += x);
  return out;
}

Summary summarise(const std::vector<double>& xs) {
  Summary s{xs.size(), mean(xs), xs[0], xs[0]};
  for (double x : xs) { s.min = std::min(s.min, x); s.max = std::max(s.max, x); }
  return s;
}
}  // namespace numlib
