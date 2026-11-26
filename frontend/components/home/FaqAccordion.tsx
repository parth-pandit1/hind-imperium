import { AccordionItem } from "@/components/ui/accordion"

export function FaqAccordion() {
  const faqs = [
    {
      question: "Is my uploaded file permanently stored on the server?",
      answer:
        "No. Uploaded binaries are written to an isolated temporary directory with random UUID filenames. An automated worker task sweeps and purges all files older than 24 hours. Hash queries never store payloads at all.",
    },
    {
      question: "Do you execute files in a dynamic VM sandbox?",
      answer:
        "No. Hind Imperium performs strictly static analysis. Binaries are parsed in memory to examine headers, section tables, entropy, strings, and YARA signatures. Untrusted code is never executed on the host system or virtual machines.",
    },
    {
      question: "What does 'Not found' in the threat intelligence section mean?",
      answer:
        "A 'not found' status indicates that neither VirusTotal nor MalwareBazaar possesses prior sighting telemetry for that SHA256 digest. Crucially, a lookup miss is NOT proof of safety — novel zero-day malware or custom internal utilities frequently have zero historical sightings.",
    },
    {
      question: "Are files uploaded to external cloud services or VirusTotal?",
      answer:
        "No. By strict design, Hind Imperium only performs hash-based lookups (SHA256) against external APIs. File payloads are never uploaded to VirusTotal, MalwareBazaar, or any external service.",
    },
    {
      question: "Can I self-host Hind Imperium in an air-gapped environment?",
      answer:
        "Yes. The platform is packaged as Docker Compose services including PostgreSQL, Redis, Celery, and local Ollama running Mistral 7B. External API keys are optional and the system functions fully offline.",
    },
  ]

  return (
    <section className="py-20 border-b border-border bg-background-cream">
      <div className="container max-w-3xl space-y-8">
        <div className="text-center space-y-2">
          <span className="text-xs uppercase font-bold tracking-wider text-accent">
            Frequently Asked Questions
          </span>
          <h2 className="font-serif text-3xl font-bold text-primary">
            Frequently Asked Questions
          </h2>
          <p className="text-xs text-muted-foreground">
            Clear answers regarding architecture, data safety, and analysis boundaries.
          </p>
        </div>

        <div className="rounded-xl border border-border bg-card p-6 shadow-soft divide-y divide-border">
          {faqs.map((faq, idx) => (
            <AccordionItem
              key={idx}
              question={faq.question}
              answer={faq.answer}
              defaultOpen={idx === 0}
            />
          ))}
        </div>
      </div>
    </section>
  )
}
