import { describe, it, expect } from "vitest"
import { defang, refang, validateHash, getSeverityColor } from "../lib/utils"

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
