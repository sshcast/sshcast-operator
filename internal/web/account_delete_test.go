package web

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"stingr.net/go/sshcast-operator/internal/db"
	sshcastv1 "stingr.net/go/sshcast-proto/gen/go/sshcast/v1"
	"stingr.net/go/sshcast-proto/pkg/auth"
)

func postAccountDelete(t *testing.T, urlStr string, payload map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal delete payload: %v", err)
	}
	resp, err := http.Post(urlStr, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", urlStr, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response from %s: %v", urlStr, err)
	}
	return resp.StatusCode, out
}

func makeDeletePayload(t *testing.T, nodeAuth *sshcastv1.NodeAuth, userPriv *auth.PrivateKey, tsMs uint64, nonce []byte) map[string]any {
	t.Helper()
	rawAuth, err := proto.Marshal(nodeAuth)
	if err != nil {
		t.Fatalf("marshal NodeAuth: %v", err)
	}
	msg := auth.CanonicalDeleteAccountBytes(nodeAuth.GetGrant().GetUserPubkey(), tsMs, nonce)
	sig, err := userPriv.SignMessage(msg)
	if err != nil {
		t.Fatalf("SignMessage delete: %v", err)
	}
	return map[string]any{
		"node_auth_proto_b64": base64.StdEncoding.EncodeToString(rawAuth),
		"timestamp_unix_ms":   tsMs,
		"nonce_b64":           base64.StdEncoding.EncodeToString(nonce),
		"user_signature_b64":  base64.StdEncoding.EncodeToString(sig),
	}
}

func TestAccountDeleteSelfServiceCascadeAndReenroll(t *testing.T) {
	env := newTestEnv(t)

	// CORS preflight on /api/v1/account/delete and /console/api/v1/account/delete.
	for _, path := range []string{"/api/v1/account/delete", "/console/api/v1/account/delete"} {
		req, _ := http.NewRequest(http.MethodOptions, env.ts.URL+path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("OPTIONS %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
			t.Fatalf("unexpected OPTIONS %s: status=%d cors=%q", path, resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
		}
	}

	// Enroll active user with recovery vault and a pairing request bound to the user.
	userPub, userPriv, userPubToken := mustGenHybridKey(t)
	state, pollToken, authURL := env.startEnrollment(userPubToken)
	r, err := http.Get(authURL)
	if err != nil {
		t.Fatalf("GET authURL: %v", err)
	}
	_ = r.Body.Close()
	_, pollOut := env.pollEnrollment(state, pollToken)
	if pollOut["status"] != "approved" {
		t.Fatalf("expected approved enrollment, got %+v", pollOut)
	}

	dbUser, err := env.queries.GetUserByPubkey(t.Context(), userPubToken)
	if err != nil {
		t.Fatalf("GetUserByPubkey: %v", err)
	}

	clientAuth := buildSignedNodeAuthWithRole(t, userPub, userPriv, nil, sshcastv1.NodeRole_NODE_ROLE_CLIENT, "workstation-del")
	rawClientAuth, _ := proto.Marshal(clientAuth)
	clientAuthB64 := base64.StdEncoding.EncodeToString(rawClientAuth)

	upsertPayload, _ := json.Marshal(map[string]any{
		"node_auth_proto_b64": clientAuthB64,
		"vault": map[string]any{
			"version":        2,
			"kdf_alg":        "scrypt",
			"kdf_params":     map[string]any{"log_n": 15, "r": 8, "p": 1},
			"salt_b64":       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 16)),
			"nonce_b64":      base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 12)),
			"ciphertext_b64": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 48)),
		},
	})
	upResp, err := http.Post(env.ts.URL+"/api/v1/recovery-vault", "application/json", bytes.NewReader(upsertPayload))
	if err != nil {
		t.Fatalf("upsert vault: %v", err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on vault upsert, got %d", upResp.StatusCode)
	}

	// Create a pairing request bound to this user.
	_, _, keyBToken := mustGenHybridKey(t)
	nodeBPub, _, _ := mustGenHybridKey(t)
	stateB, pollB, authURLB := env.startPairingEnrollment(keyBToken, "pair-b", "linux", nodeBPub, makeV2ReqEphBlob(0x44))
	rB, _ := http.Get(authURLB)
	_ = rB.Body.Close()
	_, outB := env.pollEnrollment(stateB, pollB)
	pairingID, _ := outB["pairing_id"].(string)
	if pairingID == "" {
		t.Fatalf("expected pairing_id, got %+v", outB)
	}

	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	nowMs := uint64(time.Now().UTC().UnixMilli())

	// 1. Relay role -> 403.
	relayAuth := buildSignedNodeAuthWithRole(t, userPub, userPriv, nil, sshcastv1.NodeRole_NODE_ROLE_RELAY, "relay-del")
	relayCode, _ := postAccountDelete(t, env.ts.URL+"/api/v1/account/delete", makeDeletePayload(t, relayAuth, userPriv, nowMs, nonce))
	if relayCode != http.StatusForbidden {
		t.Fatalf("expected 403 for relay role, got %d", relayCode)
	}

	// 2. Missing root signature -> 403.
	missingSigPayload := makeDeletePayload(t, clientAuth, userPriv, nowMs, nonce)
	delete(missingSigPayload, "user_signature_b64")
	missCode, _ := postAccountDelete(t, env.ts.URL+"/api/v1/account/delete", missingSigPayload)
	if missCode != http.StatusForbidden {
		t.Fatalf("expected 403 for missing root signature, got %d", missCode)
	}

	// 3. Bad root signature (signed by wrong key) -> 403.
	_, wrongPriv, _ := mustGenHybridKey(t)
	badSigCode, _ := postAccountDelete(t, env.ts.URL+"/api/v1/account/delete", makeDeletePayload(t, clientAuth, wrongPriv, nowMs, nonce))
	if badSigCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad root signature, got %d", badSigCode)
	}

	// 4. Skewed timestamp outside 5 minutes -> 401.
	skewMs := uint64(time.Now().UTC().Add(-10 * time.Minute).UnixMilli())
	skewCode, _ := postAccountDelete(t, env.ts.URL+"/api/v1/account/delete", makeDeletePayload(t, clientAuth, userPriv, skewMs, nonce))
	if skewCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for skewed timestamp, got %d", skewCode)
	}

	// 5. Short nonce (< 16 bytes) -> 400.
	shortNonceCode, _ := postAccountDelete(t, env.ts.URL+"/api/v1/account/delete", makeDeletePayload(t, clientAuth, userPriv, nowMs, nonce[:8]))
	if shortNonceCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for short nonce, got %d", shortNonceCode)
	}

	// 6. Valid self-service delete via /console prefix succeeds and cascades.
	delCode, delOut := postAccountDelete(t, env.ts.URL+"/console/api/v1/account/delete", makeDeletePayload(t, clientAuth, userPriv, nowMs, nonce))
	if delCode != http.StatusOK || delOut["ok"] != true || delOut["deleted"] != true || delOut["user_id"] != dbUser.UserID {
		t.Fatalf("expected 200 ok deleted=true user_id=%q, got %d %+v", dbUser.UserID, delCode, delOut)
	}

	if _, err := env.queries.GetUserByID(t.Context(), dbUser.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected user row deleted, got err=%v", err)
	}
	if _, err := env.queries.GetRecoveryVaultByUserID(t.Context(), dbUser.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected recovery vault cascaded, got err=%v", err)
	}
	if _, err := env.queries.GetPairingRequestByID(t.Context(), pairingID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected pairing request cascaded, got err=%v", err)
	}
	if _, err := env.queries.GetOAuthSession(t.Context(), state); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected oauth session deleted, got err=%v", err)
	}

	// 7. Re-enrollment succeeds cleanly after self-service deletion.
	state2, poll2, authURL2 := env.startEnrollment(userPubToken)
	r2, err := http.Get(authURL2)
	if err != nil {
		t.Fatalf("GET authURL2 re-enroll: %v", err)
	}
	_ = r2.Body.Close()
	code2, out2 := env.pollEnrollment(state2, poll2)
	if code2 != http.StatusOK || out2["status"] != "approved" {
		t.Fatalf("expected re-enrollment approved, got %d %+v", code2, out2)
	}
}

func TestAccountDeletePendingAllowedAndBannedRejected(t *testing.T) {
	env := newTestEnv(t)

	// Enroll a young GitHub account -> pending.
	env.nextUser.Store(mockGHUser{
		ID:        4001,
		Login:     "pending-del",
		CreatedAt: time.Now().UTC().Add(-2 * 24 * time.Hour).Format(time.RFC3339),
	})
	pendingPub, pendingPriv, pendingTok := mustGenHybridKey(t)
	stateP, _, authURLP := env.startEnrollment(pendingTok)
	rP, _ := http.Get(authURLP)
	_ = rP.Body.Close()

	pendingUser, err := env.queries.GetUserByPubkey(t.Context(), pendingTok)
	if err != nil || pendingUser.Status != "pending" {
		t.Fatalf("expected pending user, got %+v err=%v", pendingUser, err)
	}

	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	nowMs := uint64(time.Now().UTC().UnixMilli())

	pendingAuth := buildSignedNodeAuthWithRole(t, pendingPub, pendingPriv, nil, sshcastv1.NodeRole_NODE_ROLE_CLIENT, "pending-laptop")
	delCode, delOut := postAccountDelete(t, env.ts.URL+"/api/v1/account/delete", makeDeletePayload(t, pendingAuth, pendingPriv, nowMs, nonce))
	if delCode != http.StatusOK || delOut["deleted"] != true {
		t.Fatalf("expected pending user self-delete 200, got %d %+v", delCode, delOut)
	}
	if _, err := env.queries.GetUserByID(t.Context(), pendingUser.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected pending user deleted, got err=%v", err)
	}
	if _, err := env.queries.GetOAuthSession(t.Context(), stateP); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected pending user oauth session deleted, got err=%v", err)
	}

	// Enroll a mature user, ban them, then verify self-delete is rejected with 403 + privacy@sshcast.net.
	env.nextUser.Store(mockGHUser{
		ID:        4002,
		Login:     "banned-del",
		CreatedAt: time.Now().UTC().Add(-90 * 24 * time.Hour).Format(time.RFC3339),
	})
	banPub, banPriv, banTok := mustGenHybridKey(t)
	_, _, authURLB := env.startEnrollment(banTok)
	rB, _ := http.Get(authURLB)
	_ = rB.Body.Close()
	bannedUser, err := env.queries.GetUserByPubkey(t.Context(), banTok)
	if err != nil {
		t.Fatalf("GetUserByPubkey banned: %v", err)
	}

	admin := env.adminClient()
	banResp, err := admin.PostForm(env.ts.URL+"/console/users/status", url.Values{
		"csrf_token": {env.adminCSRFToken(admin)},
		"id":         {strconv.FormatInt(bannedUser.ID, 10)},
		"status":     {"banned"},
	})
	if err != nil {
		t.Fatalf("ban user: %v", err)
	}
	_ = banResp.Body.Close()

	banAuth := buildSignedNodeAuthWithRole(t, banPub, banPriv, nil, sshcastv1.NodeRole_NODE_ROLE_CLIENT, "banned-laptop")
	banDelCode, banDelOut := postAccountDelete(t, env.ts.URL+"/api/v1/account/delete", makeDeletePayload(t, banAuth, banPriv, nowMs, nonce))
	errMsg, _ := banDelOut["error"].(string)
	if banDelCode != http.StatusForbidden || banDelOut["status"] != "banned" || !strings.Contains(errMsg, "privacy@sshcast.net") {
		t.Fatalf("expected 403 banned with privacy@sshcast.net, got %d %+v", banDelCode, banDelOut)
	}
	if _, err := env.queries.GetUserByID(t.Context(), bannedUser.ID); err != nil {
		t.Fatalf("banned user must remain in DB, got err=%v", err)
	}
}

func TestAdminHardeningCSRFSecureCookieAndDeleteUser(t *testing.T) {
	env := newTestEnv(t)

	// 1. Login over plain HTTP does not set Secure cookie; X-Forwarded-Proto: https sets Secure cookie.
	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	loginForm := url.Values{
		"username": {"admin"},
		"password": {"correct-horse-battery-staple"},
	}

	httpReq, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/console/login", strings.NewReader(loginForm.Encode()))
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpResp, err := noRedirectClient.Do(httpReq)
	if err != nil {
		t.Fatalf("plain HTTP login: %v", err)
	}
	_ = httpResp.Body.Close()
	if len(httpResp.Cookies()) == 0 || httpResp.Cookies()[0].Secure {
		t.Fatalf("expected non-Secure cookie over plain HTTP, got %+v", httpResp.Cookies())
	}

	httpsReq, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/console/login", strings.NewReader(loginForm.Encode()))
	httpsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpsReq.Header.Set("X-Forwarded-Proto", "https, http")
	httpsResp, err := noRedirectClient.Do(httpsReq)
	if err != nil {
		t.Fatalf("HTTPS forwarded login: %v", err)
	}
	_ = httpsResp.Body.Close()
	if len(httpsResp.Cookies()) == 0 || !httpsResp.Cookies()[0].Secure {
		t.Fatalf("expected Secure cookie when X-Forwarded-Proto=https, got %+v", httpsResp.Cookies())
	}
	sessionCookie := httpsResp.Cookies()[0]

	// 2. Authenticate jar client and seed a user + vault + pairing + oauth session.
	jar, _ := cookiejar.New(nil)
	admin := &http.Client{Jar: jar}
	u, _ := url.Parse(env.ts.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie.Name, Value: sessionCookie.Value, Path: "/"}})

	userPub, userPriv, userPubTok := mustGenHybridKey(t)
	state, _, authURL := env.startEnrollment(userPubTok)
	r, _ := http.Get(authURL)
	_ = r.Body.Close()
	dbUser, err := env.queries.GetUserByPubkey(t.Context(), userPubTok)
	if err != nil {
		t.Fatalf("GetUserByPubkey: %v", err)
	}
	clientAuth := buildSignedNodeAuthWithRole(t, userPub, userPriv, nil, sshcastv1.NodeRole_NODE_ROLE_CLIENT, "admin-del")
	rawClientAuth, _ := proto.Marshal(clientAuth)
	upsertPayload, _ := json.Marshal(map[string]any{
		"node_auth_proto_b64": base64.StdEncoding.EncodeToString(rawClientAuth),
		"vault": map[string]any{
			"version":        2,
			"kdf_alg":        "scrypt",
			"kdf_params":     map[string]any{"log_n": 15, "r": 8, "p": 1},
			"salt_b64":       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 16)),
			"nonce_b64":      base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 12)),
			"ciphertext_b64": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 48)),
		},
	})
	upResp, _ := http.Post(env.ts.URL+"/api/v1/recovery-vault", "application/json", bytes.NewReader(upsertPayload))
	_ = upResp.Body.Close()

	_, _, keyBToken := mustGenHybridKey(t)
	nodeBPub, _, _ := mustGenHybridKey(t)
	stateB, pollB, authURLB := env.startPairingEnrollment(keyBToken, "admin-pair-b", "linux", nodeBPub, makeV2ReqEphBlob(0x45))
	rB, _ := http.Get(authURLB)
	_ = rB.Body.Close()
	_, outB := env.pollEnrollment(stateB, pollB)
	pairingID := outB["pairing_id"].(string)

	// Confirm portal HTML renders Delete button with confirmation prompt.
	portalResp, err := admin.Get(env.ts.URL + "/console/")
	if err != nil {
		t.Fatalf("GET /console/: %v", err)
	}
	portalBodyBytes, _ := io.ReadAll(portalResp.Body)
	_ = portalResp.Body.Close()
	portalBody := string(portalBodyBytes)
	if !strings.Contains(portalBody, "/console/users/delete") || !strings.Contains(portalBody, "Delete this user and all associated vault/pairing records?") {
		t.Fatalf("expected Delete form and confirmation prompt in portal HTML")
	}
	csrfTok := extractCSRFToken(t, portalBody)

	// 3. All 5 admin POST endpoints reject missing/wrong CSRF token with 403 Forbidden.
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/console/logout", url.Values{}},
		{"/console/settings/auto-approve", url.Values{"auto_approve": {"false"}}},
		{"/console/sign", url.Values{"user_pubkey": {userPubTok}}},
		{"/console/users/status", url.Values{"id": {strconv.FormatInt(dbUser.ID, 10)}, "status": {"banned"}}},
		{"/console/users/delete", url.Values{"id": {strconv.FormatInt(dbUser.ID, 10)}}},
	} {
		// Missing token.
		missResp, err := admin.PostForm(env.ts.URL+tc.path, tc.form)
		if err != nil {
			t.Fatalf("POST %s missing csrf: %v", tc.path, err)
		}
		_ = missResp.Body.Close()
		if missResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s without csrf_token, got %d", tc.path, missResp.StatusCode)
		}

		// Wrong token.
		badForm := url.Values{}
		for k, v := range tc.form {
			badForm[k] = v
		}
		badForm.Set("csrf_token", "invalid-csrf-token")
		badResp, err := admin.PostForm(env.ts.URL+tc.path, badForm)
		if err != nil {
			t.Fatalf("POST %s bad csrf: %v", tc.path, err)
		}
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s with bad csrf_token, got %d", tc.path, badResp.StatusCode)
		}
	}

	// 4. Valid POST /console/users/delete deletes user + oauth_sessions + cascades vault/pairing.
	delResp, err := admin.PostForm(env.ts.URL+"/console/users/delete", url.Values{
		"csrf_token": {csrfTok},
		"id":         {strconv.FormatInt(dbUser.ID, 10)},
	})
	if err != nil {
		t.Fatalf("POST /console/users/delete: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after redirect from /users/delete, got %d", delResp.StatusCode)
	}
	if _, err := env.queries.GetUserByID(t.Context(), dbUser.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected user deleted by admin, got err=%v", err)
	}
	if _, err := env.queries.GetOAuthSession(t.Context(), state); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected oauth session deleted by admin, got err=%v", err)
	}
	if _, err := env.queries.GetRecoveryVaultByUserID(t.Context(), dbUser.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected vault cascaded by admin delete, got err=%v", err)
	}
	if _, err := env.queries.GetPairingRequestByID(t.Context(), pairingID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected pairing request cascaded by admin delete, got err=%v", err)
	}

	// 5. Logout with valid CSRF token over X-Forwarded-Proto: https clears cookie with Secure flag.
	logoutForm := url.Values{"csrf_token": {csrfTok}}
	logoutReq, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/console/logout", strings.NewReader(logoutForm.Encode()))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.Header.Set("X-Forwarded-Proto", "https")
	logoutReq.AddCookie(&http.Cookie{Name: sessionCookie.Name, Value: sessionCookie.Value})
	logoutResp, err := noRedirectClient.Do(logoutReq)
	if err != nil {
		t.Fatalf("POST /console/logout: %v", err)
	}
	_ = logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from logout, got %d", logoutResp.StatusCode)
	}
	if len(logoutResp.Cookies()) == 0 || !logoutResp.Cookies()[0].Secure || logoutResp.Cookies()[0].MaxAge != -1 {
		t.Fatalf("expected Secure cleared cookie on HTTPS logout, got %+v", logoutResp.Cookies())
	}
}

func TestPairingRespondRejectsForgedApproverSignature(t *testing.T) {
	env := newTestEnv(t)

	// 1. Protocol v2 hybrid pairing: forged signature -> 403.
	keyAPub, keyAPriv, keyAToken := mustGenHybridKey(t)
	stateA, pollA, authURLA := env.startEnrollment(keyAToken)
	rA, _ := http.Get(authURLA)
	_ = rA.Body.Close()
	_, _ = env.pollEnrollment(stateA, pollA)

	clientAuthA := buildSignedNodeAuthWithRole(t, keyAPub, keyAPriv, nil, sshcastv1.NodeRole_NODE_ROLE_CLIENT, "workstation-v2")
	rawClientAuthA, _ := proto.Marshal(clientAuthA)
	clientAuthAB64 := base64.StdEncoding.EncodeToString(rawClientAuthA)

	_, _, keyBToken := mustGenHybridKey(t)
	nodeBPub, _, _ := mustGenHybridKey(t)
	ephBPub := makeV2ReqEphBlob(0x71)
	stateB, pollB, authURLB := env.startPairingEnrollment(keyBToken, "pair-v2", "linux", nodeBPub, ephBPub)
	rB, _ := http.Get(authURLB)
	_ = rB.Body.Close()
	_, outB := env.pollEnrollment(stateB, pollB)
	pairingID := outB["pairing_id"].(string)

	forgedBody, _ := json.Marshal(map[string]any{
		"node_auth_proto_b64":         clientAuthAB64,
		"pairing_id":                  pairingID,
		"approved":                    true,
		"approver_eph_x25519_pub_b64": base64.StdEncoding.EncodeToString(makeV2AppEphBlob(0x72)),
		"approver_signature_b64":      base64.StdEncoding.EncodeToString(makeV2SigBlob(0x73)),
		"handoff_nonce_b64":           base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x74}, 12)),
		"encrypted_handoff_b64":       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x75}, 64)),
	})
	forgedResp, err := http.Post(env.ts.URL+"/api/v1/pairing/respond", "application/json", bytes.NewReader(forgedBody))
	if err != nil {
		t.Fatalf("forged v2 pairing respond: %v", err)
	}
	_ = forgedResp.Body.Close()
	if forgedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for forged v2 approver signature, got %d", forgedResp.StatusCode)
	}

	// Verify pairing request stayed awaiting_peer and accepts a real signature afterwards.
	appEphRaw := makeV2AppEphBlob(0x72)
	nonceRaw := bytes.Repeat([]byte{0x74}, 12)
	ctRaw := bytes.Repeat([]byte{0x75}, 64)
	validSig, err := keyAPriv.SignMessage(pairingSignatureMessage(keyAPub, pairingID, appEphRaw, ephBPub, nonceRaw, ctRaw))
	if err != nil {
		t.Fatalf("SignMessage v2 valid: %v", err)
	}
	validBody, _ := json.Marshal(map[string]any{
		"node_auth_proto_b64":         clientAuthAB64,
		"pairing_id":                  pairingID,
		"approved":                    true,
		"approver_eph_x25519_pub_b64": base64.StdEncoding.EncodeToString(appEphRaw),
		"approver_signature_b64":      base64.StdEncoding.EncodeToString(validSig),
		"handoff_nonce_b64":           base64.StdEncoding.EncodeToString(nonceRaw),
		"encrypted_handoff_b64":       base64.StdEncoding.EncodeToString(ctRaw),
	})
	validResp, err := http.Post(env.ts.URL+"/api/v1/pairing/respond", "application/json", bytes.NewReader(validBody))
	if err != nil {
		t.Fatalf("valid v2 pairing respond: %v", err)
	}
	_ = validResp.Body.Close()
	if validResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid v2 approver signature, got %d", validResp.StatusCode)
	}

	// 2. Legacy v1 Ed25519 pairing: forged signature -> 403, valid v1 transcript signature -> 200.
	env.nextUser.Store(mockGHUser{
		ID:        5001,
		Login:     "legacy-pair-user",
		CreatedAt: time.Now().UTC().Add(-90 * 24 * time.Hour).Format(time.RFC3339),
	})
	v1Priv, err := auth.GenerateEd25519Key()
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	v1Pub := v1Priv.PublicKeyBytes()
	v1Tok, _ := auth.FormatUserPubKeyToken(v1Pub)
	_, _, v1AuthURL := env.startEnrollment(v1Tok)
	r1, _ := http.Get(v1AuthURL)
	_ = r1.Body.Close()

	v1ClientAuth := buildSignedNodeAuthWithRole(t, v1Pub, v1Priv, nil, sshcastv1.NodeRole_NODE_ROLE_CLIENT, "workstation-v1")
	v1RawAuth, _ := proto.Marshal(v1ClientAuth)
	v1AuthB64 := base64.StdEncoding.EncodeToString(v1RawAuth)

	v1KeyBPriv, _ := auth.GenerateEd25519Key()
	v1KeyBTok, _ := auth.FormatUserPubKeyToken(v1KeyBPriv.PublicKeyBytes())
	v1NodeBPriv, _ := auth.GenerateEd25519Key()
	v1EphB := bytes.Repeat([]byte{0x21}, 32)
	v1StateB, v1PollB, v1AuthURLB := env.startPairingEnrollment(v1KeyBTok, "pair-v1", "linux", v1NodeBPriv.PublicKeyBytes(), v1EphB)
	r1B, _ := http.Get(v1AuthURLB)
	_ = r1B.Body.Close()
	_, out1B := env.pollEnrollment(v1StateB, v1PollB)
	v1PairingID := out1B["pairing_id"].(string)

	v1AppEph := bytes.Repeat([]byte{0x22}, 32)
	v1Nonce := bytes.Repeat([]byte{0x23}, 12)
	v1Ct := bytes.Repeat([]byte{0x24}, 64)

	v1ForgedBody, _ := json.Marshal(map[string]any{
		"node_auth_proto_b64":         v1AuthB64,
		"pairing_id":                  v1PairingID,
		"approved":                    true,
		"approver_eph_x25519_pub_b64": base64.StdEncoding.EncodeToString(v1AppEph),
		"approver_signature_b64":      base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x25}, 64)),
		"handoff_nonce_b64":           base64.StdEncoding.EncodeToString(v1Nonce),
		"encrypted_handoff_b64":       base64.StdEncoding.EncodeToString(v1Ct),
	})
	v1ForgedResp, err := http.Post(env.ts.URL+"/api/v1/pairing/respond", "application/json", bytes.NewReader(v1ForgedBody))
	if err != nil {
		t.Fatalf("forged v1 pairing respond: %v", err)
	}
	_ = v1ForgedResp.Body.Close()
	if v1ForgedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for forged v1 approver signature, got %d", v1ForgedResp.StatusCode)
	}

	v1Sig, err := v1Priv.SignMessage(pairingSignatureMessage(v1Pub, v1PairingID, v1AppEph, v1EphB, v1Nonce, v1Ct))
	if err != nil {
		t.Fatalf("SignMessage v1 valid: %v", err)
	}
	v1ValidBody, _ := json.Marshal(map[string]any{
		"node_auth_proto_b64":         v1AuthB64,
		"pairing_id":                  v1PairingID,
		"approved":                    true,
		"approver_eph_x25519_pub_b64": base64.StdEncoding.EncodeToString(v1AppEph),
		"approver_signature_b64":      base64.StdEncoding.EncodeToString(v1Sig),
		"handoff_nonce_b64":           base64.StdEncoding.EncodeToString(v1Nonce),
		"encrypted_handoff_b64":       base64.StdEncoding.EncodeToString(v1Ct),
	})
	v1ValidResp, err := http.Post(env.ts.URL+"/api/v1/pairing/respond", "application/json", bytes.NewReader(v1ValidBody))
	if err != nil {
		t.Fatalf("valid v1 pairing respond: %v", err)
	}
	_ = v1ValidResp.Body.Close()
	if v1ValidResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid v1 approver signature, got %d", v1ValidResp.StatusCode)
	}
}

func TestCleanupExpired(t *testing.T) {
	env := newTestEnv(t)
	ctx := t.Context()
	now := int64(1750000000)

	_, err := env.queries.CreateOAuthSession(ctx, db.CreateOAuthSessionParams{
		State:         "expired-state",
		UserPubkey:    "sc_pub2_expired",
		PollTokenHash: "h1",
		Status:        "pending",
		ExpiresAt:     now - 1,
		CreatedAt:     now - 100,
	})
	if err != nil {
		t.Fatalf("CreateOAuthSession expired: %v", err)
	}
	_, err = env.queries.CreateOAuthSession(ctx, db.CreateOAuthSessionParams{
		State:         "fresh-state",
		UserPubkey:    "sc_pub2_fresh",
		PollTokenHash: "h2",
		Status:        "pending",
		ExpiresAt:     now + 60,
		CreatedAt:     now,
	})
	if err != nil {
		t.Fatalf("CreateOAuthSession fresh: %v", err)
	}
	_, err = env.queries.CreatePairingRequest(ctx, db.CreatePairingRequestParams{
		ID:              "expired-pair",
		OauthState:      "expired-state",
		NodeName:        "old-node",
		OsName:          "linux",
		NodePubkeyB64:   "abc",
		EphX25519PubB64: "def",
		Status:          "pending_oauth",
		ExpiresAt:       now,
		CreatedAt:       now - 100,
	})
	if err != nil {
		t.Fatalf("CreatePairingRequest expired: %v", err)
	}
	_, err = env.queries.CreatePairingRequest(ctx, db.CreatePairingRequestParams{
		ID:              "fresh-pair",
		OauthState:      "fresh-state",
		NodeName:        "new-node",
		OsName:          "linux",
		NodePubkeyB64:   "abc",
		EphX25519PubB64: "def",
		Status:          "pending_oauth",
		ExpiresAt:       now + 60,
		CreatedAt:       now,
	})
	if err != nil {
		t.Fatalf("CreatePairingRequest fresh: %v", err)
	}

	env.srv.CleanupExpired(ctx, now)

	if _, err := env.queries.GetOAuthSession(ctx, "expired-state"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected expired oauth session removed, err=%v", err)
	}
	if _, err := env.queries.GetOAuthSession(ctx, "fresh-state"); err != nil {
		t.Fatalf("expected fresh oauth session retained, err=%v", err)
	}
	if _, err := env.queries.GetPairingRequestByID(ctx, "expired-pair"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected expired pairing request removed, err=%v", err)
	}
	if _, err := env.queries.GetPairingRequestByID(ctx, "fresh-pair"); err != nil {
		t.Fatalf("expected fresh pairing request retained, err=%v", err)
	}
}
