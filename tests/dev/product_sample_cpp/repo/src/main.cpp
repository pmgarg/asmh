// numstat CLI: reads numbers from standard input and prints their summary as JSON.
// exit codes: 0 ok, 2 invalid input, 3 no numbers, 4 configuration missing
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include "stats.hpp"

static int precision_from(const std::string& dir) {
  std::ifstream f(dir + "/share/numstat.conf");
  int p = -1;
  std::string key;
  while (f >> key) { if (key == "precision") f >> p; }
  return p;
}

int main(int argc, char** argv) {
  std::string self = argv[0], dir = self.substr(0, self.find_last_of('/'));
  if (argc > 1 && std::string(argv[1]) == "--version") { std::cout << "numstat 1.0.0\n"; return 0; }
  int precision = precision_from(dir);
  if (precision < 0) { std::cerr << "configuration missing: " << dir << "/share/numstat.conf\n"; return 4; }
  std::string text((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
  std::vector<double> xs;
  std::string error;
  if (!numstat::parse(text, xs, error)) { std::cerr << error << "\n"; return 2; }
  if (xs.empty()) { std::cerr << "no numbers\n"; return 3; }
  std::cout << numstat::to_json(numstat::summarise(xs), precision) << "\n";
  return 0;
}
