import { describe, it, expect } from "vitest"
import {
  buildCopySummary,
  classifyIndicatorClient,
  defang,
  getSeverityColor,
  refang,
  validateHash,
} from "../lib/utils"
import { AnalysisResult } from "../lib/types"

describe("defang & refang utilities", () => {
  it("defangs URLs containing http", () => {
    expect(defang("http://example.com/malware")).toBe("hxxp://example[.]com/malware")
  })

  it("defangs URLs containing https", () => {
    expect(defang("https://bad-domain.ru/pay")).toBe("hxxps://bad-domain[.]ru/pay")
  })

  it("defangs IPv4 addresses", () => {
    expect(defang("194.26.29.112")).toBe("194[.]26[.]29[.]112")
  })

  it("refangs back to standard URLs and dots", () => {
    expect(refang("hxxps://bad-domain[.]ru/pay")).toBe("https://bad-domain.ru/pay")
    expect(refang("194[.]26[.]29[.]112")).toBe("194.26.29.112")
  })
})

describe("validateHash utility", () => {
  it("detects SHA256, SHA1, and MD5", () => {
    expect(validateHash("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")).toBe("sha256")
    expect(validateHash("3395856ce81f2b7382dee72602f798b642f14140")).toBe("sha1")
    expect(validateHash("44d88612fea8a8f36de82e1278abb02f")).toBe("md5")
    expect(validateHash("not_a_hash")).toBeNull()
  })
})

describe("getSeverityColor mapping", () => {
  it("returns dark-theme severity styles", () => {
    expect(getSeverityColor("critical").hex).toBe("#ef4444")
    expect(getSeverityColor("high").hex).toBe("#f97316")
    expect(getSeverityColor("medium").hex).toBe("#f59e0b")
    expect(getSeverityColor("clean").hex).toBe("#22c55e")
  })
})

describe("classifyIndicatorClient", () => {
  it("refangs and classifies hashes, URLs, domains, and public/private IPs", () => {
    const hashRes = classifyIndicatorClient("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
    expect(hashRes.type).toBe("hash")

    const urlRes = classifyIndicatorClient("hxxps[:]//evil[.]example[.]com/a(.)js")
    expect(urlRes.type).toBe("url")
    expect(urlRes.wasCleaned).toBe(true)
    expect(urlRes.cleaned).toBe("https://evil.example.com/a.js")

    const privIp = classifyIndicatorClient("192.168.1.10")
    expect(privIp.isPrivateOrReserved).toBe(true)

    const pubIp = classifyIndicatorClient("2001:4860:4860::8888")
    expect(pubIp.type).toBe("ip")
    expect(pubIp.isPrivateOrReserved).toBe(false)

    const dom = classifyIndicatorClient("xn--e1afmkfd.xn--p1ai")
    expect(dom.type).toBe("domain")

    expect(classifyIndicatorClient("localhost").isPrivateOrReserved).toBe(true)
    expect(classifyIndicatorClient("internal.local").isPrivateOrReserved).toBe(true)
    expect(classifyIndicatorClient("payload.exe").type).toBeNull()
    expect(classifyIndicatorClient("ftp://example.com/a").type).toBeNull()
    expect(classifyIndicatorClient("").type).toBeNull()
    expect(classifyIndicatorClient("a".repeat(2049)).type).toBeNull()
  })
})

describe("buildCopySummary", () => {
  it("defangs target URL and includes URLhaus findings cleanly", () => {
    const sample: AnalysisResult = {
      scan_type: "url",
      indicator_type: "url",
      indicator: "https://bad-host.example/drop.exe",
      was_cleaned: true,
      score: 90,
      verdict: "Malicious",
      severity: "critical",
      summary: "Malicious distribution URL.",
      factors: [{ label: "URLhaus Listing", points: 30, max_points: 30, reason: "Listed" }],
      hashes: {},
      file: {},
      pe: null,
      entropy: null,
      iocs: {
        ips: [],
        domains: [],
        urls: [],
        emails: [],
        registry_keys: [],
        file_paths: [],
        counts: {},
        total: 0,
      },
      yara: [],
      virustotal: { status: "ok", malicious: 15, suspicious: 0 },
      malwarebazaar: { status: "unconfigured" },
      urlhaus: {
        status: "ok",
        listed: true,
        url_status: "online",
        threat: "malware_download",
      },
    }

    const summary = buildCopySummary(sample)
    expect(summary).toContain("hxxps://bad-host[.]example/drop[.]exe")
    expect(summary).toContain("URLhaus: malware_download (online)")
    expect(summary).not.toContain("https://bad-host.example")
  })
})
