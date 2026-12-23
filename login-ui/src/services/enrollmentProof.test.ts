import { afterEach, describe, expect, it, vi } from "vitest";
import enrollTotp from "./enrollTotp";
import { enrollmentProofStep } from "./enrollmentProof";
import deleteWebauthnCredential from "./deleteWebauthnCredential";
import startRegistrationWebauthn from "./startRegistrationWebauthn";

const API = "/modules/graphql";
const RIGHT_PASSWORD = "correct horse battery staple";

/** Stub global.fetch to return one JSON payload (a GraphQL response envelope). */
function mockGraphql(payload: unknown) {
  const fetchMock = vi.fn((_url: string, _init: RequestInit) =>
    Promise.resolve({ json: () => Promise.resolve(payload) } as Response),
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

/** The GraphQL request that the service sent in its only call to fetch. */
function sentRequest(fetchMock: ReturnType<typeof mockGraphql>): {
  query: string;
  variables?: Record<string, unknown>;
} {
  expect(fetchMock).toHaveBeenCalledTimes(1);
  return JSON.parse(fetchMock.mock.calls[0][1].body as string);
}

/** A top-level GraphQL error envelope: a server DataFetchingException carries the code. */
const refusal = (code: string) => ({ errors: [{ message: code }], data: null });

const totpEnrolled = {
  data: {
    upa: {
      mfaFactors: {
        totp: {
          enroll: {
            secret: "JBSWY3DPEHPK3PXP",
            otpauthUri: "otpauth://totp/Jahia:alice?secret=JBSWY3DPEHPK3PXP",
            issuer: "Jahia",
            accountName: "alice",
          },
        },
      },
    },
  },
};

const webauthnStarted = {
  data: {
    upa: {
      mfaFactors: {
        webauthn: { startRegistration: { publicKeyCredentialCreationOptions: '{"publicKey":{}}' } },
      },
    },
  },
};

describe("enrollmentProofStep", () => {
  const success = { success: true as const };
  const failure = (code: string) => ({ success: false as const, error: { code } });

  it("goes on when the server accepted the call, with or without a password", () => {
    expect(enrollmentProofStep(success, false)).toBe("accepted");
    expect(enrollmentProofStep(success, true)).toBe("accepted");
  });

  it("asks for the password when the server answers password_required, for each factor", () => {
    expect(enrollmentProofStep(failure("factor.totp.password_required"), false)).toBe("askPassword");
    expect(enrollmentProofStep(failure("factor.webauthn.password_required"), false)).toBe(
      "askPassword",
    );
  });

  it("keeps the password field when a call that carried a password is refused", () => {
    expect(enrollmentProofStep(failure("factor.totp.invalid_password"), true)).toBe("retryPassword");
    expect(enrollmentProofStep(failure("factor.webauthn.invalid_password"), true)).toBe(
      "retryPassword",
    );
    expect(enrollmentProofStep(failure("factor.totp.locked_out"), true)).toBe("retryPassword");
    expect(enrollmentProofStep(failure("network_error"), true)).toBe("retryPassword");
  });

  it("fails without a password field when a call without a password is refused for another reason", () => {
    expect(enrollmentProofStep(failure("factor.totp.locked_out"), false)).toBe("failed");
    expect(enrollmentProofStep(failure("factor.totp.already_enrolled"), false)).toBe("failed");
    expect(enrollmentProofStep(failure("network_error"), false)).toBe("failed");
  });
});

describe("enrollTotp - current password", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends no password when called without options, as the login-time form does", async () => {
    const fetchMock = mockGraphql(totpEnrolled);

    const res = await enrollTotp(API);

    expect(res).toMatchObject({ success: true, secret: "JBSWY3DPEHPK3PXP" });
    expect(sentRequest(fetchMock).variables).not.toHaveProperty("currentPassword");
  });

  it("sends no password on a re-enrolment that is proven by a current code", async () => {
    const fetchMock = mockGraphql(totpEnrolled);

    await enrollTotp(API, { force: true, currentCode: "123456" });

    const { variables } = sentRequest(fetchMock);
    expect(variables).toMatchObject({ force: true, currentCode: "123456" });
    expect(variables).not.toHaveProperty("currentPassword");
  });

  it("sends currentPassword to the enroll mutation when the caller gives one", async () => {
    const fetchMock = mockGraphql(totpEnrolled);

    await enrollTotp(API, { currentPassword: RIGHT_PASSWORD });

    const { query, variables } = sentRequest(fetchMock);
    expect(variables).toMatchObject({ currentPassword: RIGHT_PASSWORD });
    expect(query).toContain("$currentPassword: String");
    expect(query).toContain("currentPassword: $currentPassword");
  });

  it("returns password_required as a typed error that asks for the password", async () => {
    mockGraphql(refusal("factor.totp.password_required"));

    const res = await enrollTotp(API);

    expect(res).toEqual({
      success: false,
      error: { code: "factor.totp.password_required" },
      fatalError: false,
    });
    expect(enrollmentProofStep(res, false)).toBe("askPassword");
  });

  it("returns invalid_password as a typed error that keeps the password field", async () => {
    mockGraphql(refusal("factor.totp.invalid_password"));

    const res = await enrollTotp(API, { currentPassword: "not my password" });

    expect(res).toMatchObject({ success: false, error: { code: "factor.totp.invalid_password" } });
    expect(enrollmentProofStep(res, true)).toBe("retryPassword");
  });
});

describe("startRegistrationWebauthn - current password", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends no password when called without options, as the login-time form does", async () => {
    const fetchMock = mockGraphql(webauthnStarted);

    const res = await startRegistrationWebauthn(API);

    expect(res).toEqual({ success: true, creationOptionsJson: '{"publicKey":{}}' });
    expect(sentRequest(fetchMock).variables ?? {}).not.toHaveProperty("currentPassword");
  });

  it("sends currentPassword to the startRegistration mutation when the caller gives one", async () => {
    const fetchMock = mockGraphql(webauthnStarted);

    await startRegistrationWebauthn(API, { currentPassword: RIGHT_PASSWORD });

    const { query, variables } = sentRequest(fetchMock);
    expect(variables).toEqual({ currentPassword: RIGHT_PASSWORD });
    expect(query).toContain("$currentPassword: String");
    expect(query).toContain("startRegistration(currentPassword: $currentPassword)");
  });

  it("returns password_required as a typed error that asks for the password", async () => {
    mockGraphql(refusal("factor.webauthn.password_required"));

    const res = await startRegistrationWebauthn(API);

    expect(res).toEqual({
      success: false,
      error: { code: "factor.webauthn.password_required" },
      fatalError: false,
    });
    expect(enrollmentProofStep(res, false)).toBe("askPassword");
  });

  it("returns invalid_password as a typed error that keeps the password field", async () => {
    mockGraphql(refusal("factor.webauthn.invalid_password"));

    const res = await startRegistrationWebauthn(API, { currentPassword: "not my password" });

    expect(res).toMatchObject({
      success: false,
      error: { code: "factor.webauthn.invalid_password" },
    });
    expect(enrollmentProofStep(res, true)).toBe("retryPassword");
  });

  it("returns a network error when fetch rejects", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new Error("offline"))));

    const res = await startRegistrationWebauthn(API, { currentPassword: RIGHT_PASSWORD });

    expect(res).toMatchObject({ success: false, error: { code: "network_error" } });
  });
});

describe("deleteWebauthnCredential - current password", () => {
  afterEach(() => vi.unstubAllGlobals());

  const removed = { data: { upa: { mfaFactors: { webauthn: { deleteCredential: true } } } } };

  it("sends no password on the first call", async () => {
    const fetchMock = mockGraphql(removed);
    const res = await deleteWebauthnCredential(API, "c1");
    expect(res).toEqual({ success: true });
    const { variables } = sentRequest(fetchMock);
    expect(variables).toEqual({ credentialId: "c1" });
  });

  it("sends currentPassword to the deleteCredential mutation when the caller gives one", async () => {
    const fetchMock = mockGraphql(removed);
    await deleteWebauthnCredential(API, "c1", { currentPassword: RIGHT_PASSWORD });
    const { query, variables } = sentRequest(fetchMock);
    expect(variables).toEqual({ credentialId: "c1", currentPassword: RIGHT_PASSWORD });
    expect(query).toContain("$currentPassword: String");
    expect(query).toContain("currentPassword: $currentPassword");
  });

  it("returns password_required as a typed error that asks for the password", async () => {
    mockGraphql(refusal("factor.webauthn.password_required"));
    const res = await deleteWebauthnCredential(API, "c1");
    expect(res).toEqual({
      success: false,
      error: { code: "factor.webauthn.password_required" },
      fatalError: false,
    });
    expect(enrollmentProofStep(res, false)).toBe("askPassword");
  });

  it("returns invalid_password as a typed error that keeps the password field", async () => {
    mockGraphql(refusal("factor.webauthn.invalid_password"));
    const res = await deleteWebauthnCredential(API, "c1", { currentPassword: "not my password" });
    expect(enrollmentProofStep(res, true)).toBe("retryPassword");
  });
});
