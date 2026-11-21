import { SeverityLevel } from "@/lib/types"
import { getSeverityColor } from "@/lib/utils"
import { Badge } from "@/components/ui/badge"
import {
  ShieldCheck,
  Info,
  AlertCircle,
  AlertTriangle,
  Skull,
} from "lucide-react"

interface SeverityBadgeProps {
  severity: SeverityLevel
  showIcon?: boolean
  className?: string
}

export function SeverityBadge({
  severity,
  showIcon = true,
  className = "",
}: SeverityBadgeProps) {
  const colors = getSeverityColor(severity)

  const getIcon = () => {
    switch (severity) {
      case "critical":
        return <Skull className="mr-1 h-3 w-3" />
      case "high":
        return <AlertTriangle className="mr-1 h-3 w-3" />
      case "medium":
        return <AlertCircle className="mr-1 h-3 w-3" />
      case "low":
        return <Info className="mr-1 h-3 w-3" />
      case "clean":
      default:
        return <ShieldCheck className="mr-1 h-3 w-3" />
    }
  }

  return (
    <Badge
      variant="outline"
      className={`capitalize font-semibold border ${colors.bg} ${colors.text} ${colors.border} ${className}`}
    >
      {showIcon && getIcon()}
      {severity}
    </Badge>
  )
}
