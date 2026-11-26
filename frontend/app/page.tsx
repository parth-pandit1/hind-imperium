import { Hero } from "@/components/home/Hero"
import { TrustStrip } from "@/components/home/TrustStrip"
import { QuickAnalyze } from "@/components/home/QuickAnalyze"
import { HowItWorksSteps } from "@/components/home/HowItWorksSteps"
import { FeaturesGrid } from "@/components/home/FeaturesGrid"
import { SampleReportPreview } from "@/components/home/SampleReportPreview"
import { RecentScansSection } from "@/components/home/RecentScansSection"
import { FaqAccordion } from "@/components/home/FaqAccordion"
import { CtaBand } from "@/components/home/CtaBand"

export default function HomePage() {
  return (
    <div className="flex flex-col">
      {/* 1. Hero */}
      <Hero />
      {/* 2. Trust strip */}
      <TrustStrip />
      {/* 3. Quick analyze */}
      <QuickAnalyze />
      {/* 4. How it works */}
      <HowItWorksSteps />
      {/* 5. Features grid */}
      <FeaturesGrid />
      {/* 6. Sample report preview */}
      <SampleReportPreview />
      {/* 7. Recent scans */}
      <RecentScansSection />
      {/* 8. FAQ accordion */}
      <FaqAccordion />
      {/* 9. Final CTA band */}
      <CtaBand />
    </div>
  )
}
