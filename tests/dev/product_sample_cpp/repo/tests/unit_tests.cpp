// The product's own unit tests: they pass on the correct product AND on every seeded variant.
#include <cassert>
#include <iostream>
#include "../src/stats.hpp"

int main() {
  std::vector<double> xs;
  std::string err;
  assert(numstat::parse("1 2 3.5", xs, err) && xs.size() == 3);
  auto s = numstat::summarise(xs);
  assert(s.count == 3 && s.min == 1 && s.max == 3.5);
  assert(numstat::to_json(s, 1).find("\"count\": 3") != std::string::npos);
  std::vector<double> bad;
  assert(!numstat::parse("1 x", bad, err));
  std::cout << "unit tests: 4 passed\n";
  return 0;
}
