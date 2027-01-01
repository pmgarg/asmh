#include "stats.hpp"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <sstream>

namespace numstat {
bool parse(const std::string& text, std::vector<double>& out, std::string& error) {
  std::istringstream in(text);
  std::string tok;
  while (in >> tok) {
    char* end = nullptr;
    double v = std::strtod(tok.c_str(), &end);
    if (end == tok.c_str() || *end != '\0' || !std::isfinite(v)) { error = "not a number: " + tok; return false; }
    out.push_back(v);
  }
  return true;
}

Summary summarise(const std::vector<double>& xs) {
  Summary s{xs.size(), 0.0, xs[0], xs[0]};
  double sum = 0.0;
  for (double x : xs) { sum += x; s.min = std::min(s.min, x); s.max = std::max(s.max, x); }
  s.mean = sum / static_cast<double>(xs.size());
  return s;
}

std::string to_json(const Summary& s, int precision) {
  char buf[256];
  std::snprintf(buf, sizeof buf, "{\"count\": %zu, \"mean\": %.*f, \"min\": %.*f, \"max\": %.*f}", s.count, precision, s.mean,
                precision, s.min, precision, s.max);
  return buf;
}
}  // namespace numstat
