import type { Config } from "tailwindcss"

const config: Config = {
  content: [
    "./app/**/*.{ts,tsx}",
    "./components/**/*.{ts,tsx}",
    "./lib/**/*.{ts,tsx}",
  ],
  theme: {
    container: {
      center: true,
      padding: "1.5rem",
      screens: { "2xl": "1360px" },
    },
    extend: {
      colors: {
        border: "hsl(var(--border))",
        input: "hsl(var(--input))",
        ring: "hsl(var(--ring))",
        background: "hsl(var(--background))",
        "background-cream": "hsl(var(--background-cream))",
        foreground: "hsl(var(--foreground))",
        primary: {
          DEFAULT: "hsl(var(--primary))",
          foreground: "hsl(var(--primary-foreground))",
        },
        secondary: {
          DEFAULT: "hsl(var(--secondary))",
          foreground: "hsl(var(--secondary-foreground))",
        },
        accent: {
          DEFAULT: "hsl(var(--accent))",
          foreground: "hsl(var(--accent-foreground))",
          hover: "hsl(var(--accent-hover))",
        },
        muted: {
          DEFAULT: "hsl(var(--muted))",
          foreground: "hsl(var(--muted-foreground))",
        },
        card: {
          DEFAULT: "hsl(var(--card))",
          foreground: "hsl(var(--card-foreground))",
        },
        popover: {
          DEFAULT: "hsl(var(--popover))",
          foreground: "hsl(var(--popover-foreground))",
        },
        severity: {
          clean: {
            DEFAULT: "hsl(var(--severity-clean))",
            bg: "hsl(var(--severity-clean-bg))",
            border: "hsl(var(--severity-clean-border))",
          },
          low: {
            DEFAULT: "hsl(var(--severity-low))",
            bg: "hsl(var(--severity-low-bg))",
            border: "hsl(var(--severity-low-border))",
          },
          medium: {
            DEFAULT: "hsl(var(--severity-medium))",
            bg: "hsl(var(--severity-medium-bg))",
            border: "hsl(var(--severity-medium-border))",
          },
          high: {
            DEFAULT: "hsl(var(--severity-high))",
            bg: "hsl(var(--severity-high-bg))",
            border: "hsl(var(--severity-high-border))",
          },
          critical: {
            DEFAULT: "hsl(var(--severity-critical))",
            bg: "hsl(var(--severity-critical-bg))",
            border: "hsl(var(--severity-critical-border))",
          },
        },
      },
      borderRadius: {
        xl: "0.875rem",
        lg: "var(--radius)",
        md: "calc(var(--radius) - 2px)",
        sm: "calc(var(--radius) - 4px)",
      },
      fontFamily: {
        serif: ["var(--font-serif)", "Fraunces", "Georgia", "serif"],
        sans: ["var(--font-sans)", "Inter", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "JetBrains Mono", "monospace"],
      },
      boxShadow: {
        soft: "0 4px 20px -2px rgba(28, 27, 25, 0.05), 0 2px 6px -1px rgba(28, 27, 25, 0.03)",
        "soft-md": "0 10px 30px -4px rgba(28, 27, 25, 0.07), 0 4px 10px -2px rgba(28, 27, 25, 0.04)",
      },
    },
  },
  plugins: [require("tailwindcss-animate")],
}

export default config
