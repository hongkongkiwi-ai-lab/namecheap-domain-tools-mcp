import test from "node:test";
import assert from "node:assert/strict";
import { createWorker } from "./src/index.js";

const BASE_ENV = {
  NAMECHEAP_API_USER: "apiuser",
  NAMECHEAP_API_KEY: "secret-api-key",
  NAMECHEAP_USERNAME: "apiuser",
  NAMECHEAP_CLIENT_IP: "203.0.113.10",
};

function makeReq(path, { method = "POST", headers = {}, body } = {}) {
  const init = {
    method,
    headers: {
      ...(method === "POST" ? { "Content-Type": "application/json" } : {}),
      ...headers,
    },
  };
  if (body !== undefined) {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  return new Request(`https://worker.example${path}`, init);
}

test("GET /health reports ok and auth status even when MCP_TOKEN is set", async () => {
  const worker = createWorker();

  const resOpen = await worker.fetch(makeReq("/health", { method: "GET" }), BASE_ENV);
  assert.equal(resOpen.status, 200);
  const bodyOpen = await resOpen.json();
  assert.equal(bodyOpen.status, "ok");
  assert.equal(bodyOpen.serverInfo.name, "namecheap-domain-tools-mcp");
  assert.equal(bodyOpen.auth, "disabled");

  const resLocked = await worker.fetch(makeReq("/health", { method: "GET" }), {
    ...BASE_ENV,
    MCP_TOKEN: "top-secret-token",
  });
  assert.equal(resLocked.status, 200);
  const bodyLocked = await resLocked.json();
  assert.equal(bodyLocked.auth, "enabled");
});

test("POST /mcp enforces optional Bearer MCP_TOKEN auth", async () => {
  const worker = createWorker();
  const envWithAuth = { ...BASE_ENV, MCP_TOKEN: "mcp-secret-123" };
  const initBody = {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-06-18" },
  };

  // Missing Authorization -> 401
  const missing = await worker.fetch(makeReq("/mcp", { body: initBody }), envWithAuth);
  assert.equal(missing.status, 401);
  assert.equal(missing.headers.get("www-authenticate"), "Bearer");
  const missingJson = await missing.json();
  assert.equal(missingJson.error.code, -32001);

  // Wrong token -> 401
  const wrong = await worker.fetch(
    makeReq("/mcp", {
      headers: { Authorization: "Bearer wrong-token" },
      body: initBody,
    }),
    envWithAuth
  );
  assert.equal(wrong.status, 401);

  // Valid Bearer token -> 200
  const ok = await worker.fetch(
    makeReq("/mcp", {
      headers: { Authorization: "Bearer mcp-secret-123" },
      body: initBody,
    }),
    envWithAuth
  );
  assert.equal(ok.status, 200);
  const okJson = await ok.json();
  assert.equal(okJson.result.protocolVersion, "2025-06-18");

  // Without MCP_TOKEN, requests are allowed without Authorization header
  const open = await worker.fetch(makeReq("/mcp", { body: initBody }), BASE_ENV);
  assert.equal(open.status, 200);
});

test("HTTP validation and JSON-RPC lifecycle (initialize, notifications, errors)", async () => {
  const worker = createWorker();

  const getMcp = await worker.fetch(makeReq("/mcp", { method: "GET" }), BASE_ENV);
  assert.equal(getMcp.status, 405);
  assert.equal(getMcp.headers.get("allow"), "POST");

  const notFound = await worker.fetch(makeReq("/nope", { method: "GET" }), BASE_ENV);
  assert.equal(notFound.status, 404);

  const badType = await worker.fetch(
    makeReq("/mcp", { headers: { "Content-Type": "text/plain" }, body: "{}" }),
    BASE_ENV
  );
  assert.equal(badType.status, 415);

  const badJson = await worker.fetch(makeReq("/mcp", { body: "{not-json" }), BASE_ENV);
  assert.equal(badJson.status, 400);
  const badJsonBody = await badJson.json();
  assert.equal(badJsonBody.error.code, -32700);

  const notif = await worker.fetch(
    makeReq("/mcp", { body: { jsonrpc: "2.0", method: "notifications/initialized" } }),
    BASE_ENV
  );
  assert.equal(notif.status, 202);
  assert.equal(await notif.text(), "");

  const initFallback = await worker.fetch(
    makeReq("/mcp", {
      body: { jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } },
    }),
    BASE_ENV
  );
  assert.equal(initFallback.status, 200);
  const initJson = await initFallback.json();
  assert.equal(initJson.result.protocolVersion, "2025-06-18");
  assert.equal(initJson.result.serverInfo.name, "namecheap-domain-tools-mcp");
});

test("tools/list reflects security policy modes", async () => {
  const worker = createWorker();

  // Default safe mode hides billing
  const safeRes = await worker.fetch(
    makeReq("/mcp", { body: { jsonrpc: "2.0", id: 1, method: "tools/list" } }),
    BASE_ENV
  );
  const safeTools = (await safeRes.json()).result.tools;
  const safeNames = safeTools.map((t) => t.name);
  assert.deepEqual(safeNames, ["domains", "dns", "security", "transfers", "account"]);

  // Read-only mode marks tools readOnlyHint=true and excludes write actions
  const roRes = await worker.fetch(
    makeReq("/mcp", { body: { jsonrpc: "2.0", id: 2, method: "tools/list" } }),
    { ...BASE_ENV, NAMECHEAP_MODE: "read-only" }
  );
  const roTools = (await roRes.json()).result.tools;
  for (const t of roTools) {
    assert.equal(t.annotations.readOnlyHint, true);
  }
  const roDns = roTools.find((t) => t.name === "dns");
  assert.deepEqual(roDns.inputSchema.properties.action.enum, [
    "get",
    "get_email_forwarding",
    "security_audit",
  ]);

  // Paid mode exposes billing
  const paidRes = await worker.fetch(
    makeReq("/mcp", { body: { jsonrpc: "2.0", id: 3, method: "tools/list" } }),
    { ...BASE_ENV, NAMECHEAP_ALLOW_PURCHASE: "1" }
  );
  const paidNames = (await paidRes.json()).result.tools.map((t) => t.name);
  assert.ok(paidNames.includes("billing"));
});

test("mocked Namecheap XML API tools/call: domains.list & account.balances via NAMECHEAP_PROXY_URL", async () => {
  const captured = [];
  const mockFetch = async (url, init = {}) => {
    captured.push({ url: String(url), method: init.method || "GET", headers: init.headers || {} });
    const parsedUrl = new URL(String(url));
    const cmd = parsedUrl.searchParams.get("Command");
    if (cmd === "namecheap.domains.getList") {
      return new Response(
        `<?xml version="1.0" encoding="utf-8"?>
        <ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
          <Errors />
          <Warnings />
          <CommandResponse Type="namecheap.domains.getList">
            <DomainGetListResult>
              <Domain ID="101" Name="example.com" User="apiuser" Created="01/01/2023" Expires="01/01/2027" IsExpired="false" IsLocked="true" AutoRenew="true" WhoisGuard="ENABLED" IsOurDNS="true" />
            </DomainGetListResult>
            <Paging>
              <TotalItems>1</TotalItems>
              <CurrentPage>1</CurrentPage>
              <PageSize>50</PageSize>
            </Paging>
          </CommandResponse>
        </ApiResponse>`,
        { status: 200 }
      );
    }
    if (cmd === "namecheap.users.getBalances") {
      return new Response(
        `<?xml version="1.0" encoding="utf-8"?>
        <ApiResponse Status="OK">
          <Errors />
          <CommandResponse>
            <UserGetBalancesResult Currency="USD" AvailableBalance="42.50" AccountBalance="42.50" EarnedAmount="0.00" WithheldAmount="0.00" FundsRequiredForAutoRenew="12.00" />
          </CommandResponse>
        </ApiResponse>`,
        { status: 200 }
      );
    }
    throw new Error(`Unexpected command: ${cmd}`);
  };

  const worker = createWorker(mockFetch);
  const proxyEnv = {
    ...BASE_ENV,
    MCP_TOKEN: "client-token",
    NAMECHEAP_PROXY_URL: "https://proxy.example.net/namecheap/",
    NAMECHEAP_PROXY_TOKEN: "proxy-secret-xyz",
  };

  const domainsRes = await worker.fetch(
    makeReq("/mcp", {
      headers: { Authorization: "Bearer client-token" },
      body: {
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "domains", arguments: { action: "list" } },
      },
    }),
    proxyEnv
  );
  assert.equal(domainsRes.status, 200);
  const domainsPayload = await domainsRes.json();
  assert.equal(domainsPayload.result.isError, false);
  const domainsData = JSON.parse(domainsPayload.result.content[0].text);
  assert.equal(domainsData.domains.length, 1);
  assert.equal(domainsData.domains[0].name, "example.com");
  assert.equal(domainsData.domains[0].isLocked, true);
  assert.equal(domainsData.paging.totalItems, 1);

  assert.equal(captured.length, 1);
  assert.ok(captured[0].url.startsWith("https://proxy.example.net/namecheap?"));
  assert.equal(captured[0].headers.Authorization, "Bearer proxy-secret-xyz");

  const balRes = await worker.fetch(
    makeReq("/mcp", {
      headers: { Authorization: "Bearer client-token" },
      body: {
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "account", arguments: { action: "balances" } },
      },
    }),
    proxyEnv
  );
  const balPayload = await balRes.json();
  assert.equal(balPayload.result.isError, false);
  const balData = JSON.parse(balPayload.result.content[0].text);
  assert.equal(balData.currency, "USD");
  assert.equal(balData.availableBalance, "42.50");
});

test("mocked Namecheap XML API tools/call: dns safe merge, protected record guard, and security_audit", async () => {
  const calls = [];
  const mockFetch = async (url, init = {}) => {
    const method = init.method || "GET";
    const params =
      method === "POST"
        ? new URLSearchParams(init.body)
        : new URL(String(url)).searchParams;
    const cmd = params.get("Command");
    calls.push({ cmd, method, params: Object.fromEntries(params.entries()) });

    if (cmd === "namecheap.domains.dns.getHosts") {
      return new Response(
        `<ApiResponse Status="OK">
          <Errors />
          <CommandResponse>
            <DomainDNSGetHostsResult Domain="example.com" EmailType="MX" IsUsingOurDNS="true">
              <host HostId="10" Name="@" Type="A" Address="1.1.1.1" TTL="600" IsActive="true" />
              <host HostId="11" Name="@" Type="MX" Address="mail.example.com" MXPref="10" TTL="1800" IsActive="true" />
              <host HostId="12" Name="@" Type="TXT" Address="v=spf1 -all" TTL="1800" IsActive="true" />
            </DomainDNSGetHostsResult>
          </CommandResponse>
        </ApiResponse>`,
        { status: 200 }
      );
    }
    if (cmd === "namecheap.domains.dns.setHosts") {
      return new Response(
        `<ApiResponse Status="OK">
          <Errors />
          <CommandResponse>
            <DomainDNSSetHostsResult Domain="example.com" IsSuccess="true" />
          </CommandResponse>
        </ApiResponse>`,
        { status: 200 }
      );
    }
    throw new Error(`Unexpected command: ${cmd}`);
  };

  const worker = createWorker(mockFetch);

  // 1. Safe merge adds an api A record while preserving @ A, MX, SPF TXT
  const setRes = await worker.fetch(
    makeReq("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: {
          name: "dns",
          arguments: {
            action: "set",
            domain: "example.com",
            record: { name: "api", type: "A", address: "3.3.3.3", ttl: 300 },
          },
        },
      },
    }),
    BASE_ENV
  );
  const setJson = await setRes.json();
  assert.equal(setJson.result.isError, false);
  const setData = JSON.parse(setJson.result.content[0].text);
  assert.equal(setData.isSuccess, true);
  assert.equal(setData.recordCount, 4);

  const postCall = calls.find((c) => c.cmd === "namecheap.domains.dns.setHosts");
  assert.ok(postCall);
  assert.equal(postCall.method, "POST");
  assert.equal(postCall.params.HostName1, "@");
  assert.equal(postCall.params.RecordType2, "MX");
  assert.equal(postCall.params.MXPref2, "10");
  assert.equal(postCall.params.HostName4, "api");
  assert.equal(postCall.params.Address4, "3.3.3.3");

  // 2. Deleting protected MX without force: true is blocked
  const delBlockedRes = await worker.fetch(
    makeReq("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: {
          name: "dns",
          arguments: { action: "delete", domain: "example.com", type: "MX" },
        },
      },
    }),
    BASE_ENV
  );
  const delBlockedJson = await delBlockedRes.json();
  assert.equal(delBlockedJson.result.isError, true);
  assert.match(delBlockedJson.result.content[0].text, /protected DNS record/);

  // 3. security_audit evaluates SPF/DMARC/CAA
  const auditRes = await worker.fetch(
    makeReq("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 22,
        method: "tools/call",
        params: {
          name: "dns",
          arguments: { action: "security_audit", domain: "example.com" },
        },
      },
    }),
    BASE_ENV
  );
  const auditJson = await auditRes.json();
  assert.equal(auditJson.result.isError, false);
  const auditData = JSON.parse(auditJson.result.content[0].text);
  assert.equal(auditData.domain, "example.com");
  assert.equal(auditData.score, 70);
  assert.equal(auditData.grade, "C");
});

test("Namecheap XML API errors surface cleanly as tool isError=true", async () => {
  const mockFetch = async () =>
    new Response(
      `<ApiResponse Status="ERROR">
        <Errors>
          <Error Number="1011102">API Key is invalid or API access has not been enabled</Error>
        </Errors>
      </ApiResponse>`,
      { status: 200 }
    );

  const worker = createWorker(mockFetch);
  const res = await worker.fetch(
    makeReq("/mcp", {
      body: {
        jsonrpc: "2.0",
        id: 30,
        method: "tools/call",
        params: { name: "domains", arguments: { action: "check", domain: "example.com" } },
      },
    }),
    BASE_ENV
  );
  const json = await res.json();
  assert.equal(json.result.isError, true);
  assert.match(json.result.content[0].text, /1011102/);
});
