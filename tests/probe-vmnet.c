// Manual privileged lifecycle probe. Run through probe-vmnet-lifecycle.sh.
#include "../src/vmnet-session.h"
#ifndef T2U_VMNET_EMBEDDED
int main(void) { return runVmnetSession(NULL, 15); }
#endif
