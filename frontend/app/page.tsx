import { Hero } from "@/components/home/Hero"
import { UploadZone } from "@/components/home/UploadZone"
import { HashSearch } from "@/components/home/HashSearch"
import { StatsStrip } from "@/components/home/StatsStrip"
import { HowItWorks } from "@/components/home/HowItWorks"
import { RecentScans } from "@/components/home/RecentScans"
import { PrivacyNote } from "@/components/home/PrivacyNote"

export default function HomePage() {
  return (
    <div className="flex flex-col gap-4 pb-12">
      <Hero />
      <UploadZone />
      <HashSearch />
      <StatsStrip />
      <HowItWorks />
      <RecentScans />
      <PrivacyNote />
    </div>
  )
}
