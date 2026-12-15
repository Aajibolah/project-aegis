import { ArrowLeft, ArrowRight, GitFork, Menu, X } from "lucide-react"
import { marked } from "marked"
import { useEffect, useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { REPO, VERSION } from "@/lib/site"
import { cn } from "@/lib/utils"

const files = import.meta.glob("../docs/*.md", { query: "?raw", import: "default", eager: true }) as Record<string, string>

interface Page {
  slug: string
  title: string
  html: string
}

marked.use({
  renderer: {
    // Screenshots open at full size, which matters on a phone.
    image({ href, text }) {
      return `<a href="${href}" target="_blank" rel="noreferrer"><img src="${href}" alt="${text}" loading="lazy"></a>`
    },
    link({ href, tokens }) {
      const text = this.parser.parseInline(tokens)
      const external = /^https?:/.test(href)
      return `<a href="${href}"${external ? ' target="_blank" rel="noreferrer"' : ""}>${text}</a>`
    },
  },
})

/** One page per file in src/docs, ordered by the number in the file name. */
export const pages: Page[] = Object.entries(files)
  .sort(([a], [b]) => a.localeCompare(b))
  .map(([path, raw]) => {
    const slug = path.replace(/^.*\/\d+-/, "").replace(/\.md$/, "")
    const text = raw.replaceAll("{{VERSION}}", VERSION)
    const title = /^# (.+)$/m.exec(text)?.[1] ?? slug
    return { slug, title, html: marked.parse(text, { async: false }) as string }
  })

export function slugFromHash(hash: string): string | null {
  const m = /^#\/docs(?:\/([\w-]+))?/.exec(hash)
  if (!m) return null
  return m[1] ?? pages[0].slug
}

export function Docs({ slug }: { slug: string }) {
  const index = Math.max(0, pages.findIndex((p) => p.slug === slug))
  const page = pages[index]
  const html = useMemo(() => page.html, [page])
  useEffect(() => {
    window.scrollTo({ top: 0 })
    document.title = `${page.title} · Aegis docs`
    return () => {
      document.title = "Project Aegis"
    }
  }, [page])

  // Small screens show the page list in a menu. It closes when a page is
  // chosen, on Escape, and when the window grows wide enough for the sidebar.
  const [open, setOpen] = useState(false)
  useEffect(() => setOpen(false), [slug])
  useEffect(() => {
    if (!open) return
    const wide = window.matchMedia("(min-width: 64rem)")
    const close = () => setOpen(false)
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && close()
    window.addEventListener("keydown", onKey)
    wide.addEventListener("change", close)
    document.body.style.overflow = "hidden"
    return () => {
      window.removeEventListener("keydown", onKey)
      wide.removeEventListener("change", close)
      document.body.style.overflow = ""
    }
  }, [open])

  const links = (
    <ul className="flex flex-col gap-1">
      {pages.map((p) => (
        <li key={p.slug}>
          <a
            href={`#/docs/${p.slug}`}
            onClick={() => setOpen(false)}
            aria-current={p.slug === page.slug ? "page" : undefined}
            className={cn(
              "block rounded-md px-3 py-2 text-sm transition-colors duration-150 lg:py-1.5",
              p.slug === page.slug ? "bg-accent font-medium text-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            {p.title}
          </a>
        </li>
      ))}
    </ul>
  )

  const prev = pages[index - 1]
  const next = pages[index + 1]
  return (
    <>
      <header className="sticky top-0 z-10 border-b bg-background/80 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-5">
          <div className="flex items-center gap-2">
            <Button
              variant="ghost"
              size="sm"
              className="-ml-2 lg:hidden"
              aria-expanded={open}
              aria-controls="docs-menu"
              aria-label={open ? "Close the documentation menu" : "Open the documentation menu"}
              onClick={() => setOpen((v) => !v)}
            >
              {open ? <X /> : <Menu />}
            </Button>
            <a href="#top" className="flex items-center gap-2 font-medium">
              <img src="./favicon.svg" alt="" className="size-6" /> Aegis
              <span className="text-muted-foreground">/ docs</span>
            </a>
          </div>
          <Button asChild variant="outline" size="sm">
            <a href={REPO}>
              <GitFork /> GitHub
            </a>
          </Button>
        </div>
      </header>
      {open && (
        <nav id="docs-menu" aria-label="Documentation menu" className="fixed inset-x-0 top-14 bottom-0 z-20 overflow-y-auto border-t bg-background px-3 py-3 lg:hidden">
          {links}
        </nav>
      )}
      <div className="mx-auto grid max-w-6xl grid-cols-[minmax(0,1fr)] gap-6 px-5 py-8 lg:grid-cols-[16.5rem_minmax(0,1fr)] lg:gap-8">
        <nav aria-label="Documentation" className="hidden min-w-0 lg:sticky lg:top-20 lg:block lg:max-h-[calc(100dvh-6rem)] lg:self-start lg:overflow-y-auto">
          {links}
        </nav>
        <article className="min-w-0">
          <div className="doc" dangerouslySetInnerHTML={{ __html: html }} />
          <div className="mt-12 flex flex-wrap justify-between gap-3 border-t pt-6">
            {prev ? (
              <Button asChild variant="ghost">
                <a href={`#/docs/${prev.slug}`}>
                  <ArrowLeft /> {prev.title}
                </a>
              </Button>
            ) : (
              <span />
            )}
            {next && (
              <Button asChild variant="ghost">
                <a href={`#/docs/${next.slug}`}>
                  {next.title} <ArrowRight />
                </a>
              </Button>
            )}
          </div>
        </article>
      </div>
    </>
  )
}
