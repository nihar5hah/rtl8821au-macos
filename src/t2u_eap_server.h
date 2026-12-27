// C ABI wrapper around wpa_supplicant 2.12 src/eap_server (separate TU so its
// eap_server/eap.h header guard never collides with eap_peer/eap.h in t2u.c).
#ifndef T2U_EAP_SERVER_WRAP_H
#define T2U_EAP_SERVER_WRAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Lookup callback: fills *outMethod (EAP_TYPE_TLS/PEAP/TTLS/MSCHAPV2) and, for
// phase2 or non-TLS inner methods, copies password into outPassword (NUL-terminated).
// Returns 0 to allow user, -1 to reject.
typedef int (*T2uEapUserLookup)(void *ctx, const uint8_t *identity, size_t identityLen,
                                int phase2, int *outMethod, char *outPassword,
                                size_t outPasswordCap);

bool t2uEapServerRegisterMethods(void);
// Pin the wpa_supplicant tls_init() handle's server SSL_CTX to TLS >= 1.2.
bool t2uEapServerSetMinTls12(void *tlsCtx);
void *t2uEapServerCreate(void *sslCtx, T2uEapUserLookup lookup, void *lookupCtx,
                         const uint8_t peerAddr[6]);
void t2uEapServerDestroy(void *handle);
// Step machine, harvest any new outgoing EAP requests into internal FIFO.
int t2uEapServerStep(void *handle);
// Deliver an EAP-Response (starting at EAP code byte, full EAP packet). Steps SM.
int t2uEapServerRxResponse(void *handle, const uint8_t *eap, size_t eapLen);
// Trigger EAP request retransmission (retransWhile = 0) and step.
int t2uEapServerRetransmit(void *handle);
// Pop oldest queued outgoing EAP payload (EAP header onward, no EAPOL header).
// Returns 1 if a packet was popped, 0 if FIFO empty, -1 on error.
int t2uEapServerPopTx(void *handle, uint8_t *out, size_t cap, size_t *outLen);
// Copy 64-byte MSK when EAP has succeeded. Returns 0 on success.
int t2uEapServerGetMsk(void *handle, uint8_t *out, size_t *outLen);
bool t2uEapServerSucceeded(void *handle);
bool t2uEapServerFailed(void *handle);
void t2uEapServerStopPort(void *handle);
void t2uEapServerDescribe(void *handle, char *methodBuf, size_t methodCap,
                          char *idBuf, size_t idCap);

#endif
