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

  it("defangs domains", () => {
    expect(defang("evil-c2.onion")).toBe("evil-c2[.]onion")
  })

  it("refangs back to standard URLs and dots", () => {
    expect(refang("hxxps://bad-domain[.]ru/pay")).toBe("https://bad-domain.ru/pay")
    expect(refang("194[.]26[.]29[.]112")).toBe("194.26.29.112")
  })
})

describe("validateHash utility", () => {
  it("detects 64-character hex as SHA256", () => {
    const sha256 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
    expect(validateHash(sha256)).toBe("sha256")
  })

  it("detects 40-character hex as SHA1", () => {
    const sha1 = "5ff465c4046d3e7d5812e9b2877ef94e104e138c"
    expect(validateHash(sha1)).toBe("sha1")
  })

  it("detects 32-character hex as MD5", () => {
    const md5 = "84c82835a5d21bbcf75a61706d8ab549"
    expect(validateHash(md5)).toBe("md5")
  })

  it("handles uppercase hex by normalizing", () => {
    const sha256Upper = "ED01EBFBC9EB5BBEA545AF4D01BF5F1071661840480439C6E5BABE8E080E41AA"
    expect(validateHash(sha256Upper)).toBe("sha256")
  })

  it("rejects non-hex or invalid lengths", () => {
    expect(validateHash("not_a_hash")).toBeNull()
    expect(validateHash("12345")).toBeNull()
    expect(validateHash("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")).toBeNull()
  })
})

describe("getSeverityColor mapping", () => {
  it("returns critical colors and red hex", () => {
    const res = getSeverityColor("critical")
    expect(res.hex).toBe("#ef4444")
    expect(res.text).toContain("red")
  })

  it("returns high colors and orange hex", () => {
    const res = getSeverityColor("high")
    expect(res.hex).toBe("#f97316")
    expect(res.text).toContain("orange")
  })

  it("returns medium colors and amber hex", () => {
    const res = getSeverityColor("medium")
    expect(res.hex).toBe("#f59e0b")
    expect(res.text).toContain("amber")
  })

  it("returns low colors and blue hex", () => {
    const res = getSeverityColor("low")
    expect(res.hex).toBe("#3b82f6")
    expect(res.text).toContain("blue")
  })

  it("returns clean colors and emerald hex", () => {
    const res = getSeverityColor("clean")
    expect(res.hex).toBe("#10b981")
    expect(res.text).toContain("emerald")
  })
})
