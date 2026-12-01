// Leak detection off at build time (SPEC §6.2 item 15): liblsof leaks on every gather by design
// (process-lifetime caches), and leaks are not the bug class this integration fuzzes for.
// ASan and UBSan stay fully active.
extern "C" int __lsan_is_turned_off() { return 1; }
