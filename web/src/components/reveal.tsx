import type { CSSProperties, ReactNode } from "react"
import { useInView } from "@/lib/hooks"
import { cn } from "@/lib/utils"

export function Reveal({ children, delay = 0, className }: { children: ReactNode; delay?: number; className?: string }) {
  const [ref, shown] = useInView<HTMLDivElement>({ once: true, threshold: 0.1 })
  return (
    <div ref={ref} data-shown={shown} className={cn("enter", className)} style={{ "--delay": `${delay}ms` } as CSSProperties}>
      {children}
    </div>
  )
}
