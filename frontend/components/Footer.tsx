import { BookOpen, ExternalLink, Github, Linkedin, Lock } from "lucide-react"

const LINKS = [
  {
    label: "Portfolio",
    href: "https://parth-portfolio-peach.vercel.app/",
    icon: ExternalLink,
  },
  {
    label: "GitHub",
    href: "https://github.com/parth-pandit1",
    icon: Github,
  },
  {
    label: "LinkedIn",
    href: "https://www.linkedin.com/in/parth-sharma-1b8731329/",
    icon: Linkedin,
  },
  {
    label: "Medium",
    href: "https://medium.com/@parthpandit402",
    icon: BookOpen,
  },
]

export function Footer() {
  return (
    <footer className="mt-auto border-t border-cyan-500/15 bg-slate-950/75 py-6 backdrop-blur-md print:border-slate-300 print:bg-white">
      <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 sm:flex-row sm:items-center sm:justify-between sm:px-6">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-400 print:text-slate-700">
          <span className="font-semibold text-slate-200 print-text-dark">Built by Parth</span>
          <nav aria-label="Developer links" className="flex flex-wrap items-center gap-3 print:hidden">
            {LINKS.map((item) => {
              const Icon = item.icon
              return (
                <a
                  key={item.label}
                  href={item.href}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-slate-400 transition-colors hover:text-cyan-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded"
                >
                  <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{item.label}</span>
                </a>
              )
            })}
          </nav>
        </div>

        <p className="inline-flex items-center gap-1.5 text-xs text-slate-400 print:text-slate-700">
          <Lock className="h-3.5 w-3.5 shrink-0 text-cyan-400 print:text-slate-700" aria-hidden="true" />
          <span>Files are analyzed and deleted immediately. Nothing is stored.</span>
        </p>
      </div>
    </footer>
  )
}
