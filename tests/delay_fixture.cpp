extern "C" __declspec(dllimport) int fixture_named();
extern "C" __declspec(dllimport) int fixture_ordinal();
int main() { return fixture_named() + fixture_ordinal(); }
