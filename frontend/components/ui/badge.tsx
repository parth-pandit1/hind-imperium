import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"

const badgeVariants = cva(
  "inline-flex items-center rounded-md border px-2.5 py-0.5 text-xs font-semibold transition-colors focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2",
  {
    variants: {
      variant: {
        default:
          "border-transparent bg-primary text-primary-foreground",
        secondary:
          "border-border bg-secondary text-secondary-foreground",
        outline:
          "border-border text-foreground",
        saffron:
          "border-accent/30 bg-accent/10 text-accent font-semibold",
        clean:
          "border-emerald-200 bg-emerald-50 text-emerald-800 font-medium",
        low:
          "border-blue-200 bg-blue-50 text-blue-800 font-medium",
        medium:
          "border-amber-200 bg-amber-50 text-amber-900 font-medium",
        high:
          "border-orange-200 bg-orange-50 text-orange-900 font-medium",
        critical:
          "border-red-200 bg-red-50 text-red-800 font-medium",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
)

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <div className={cn(badgeVariants({ variant }), className)} {...props} />
  )
}

export { Badge, badgeVariants }
