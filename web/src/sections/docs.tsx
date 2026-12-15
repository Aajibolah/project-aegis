import { ArrowLeft, ArrowRight, GitFork } from "lucide-react"
import { marked } from "marked"
import { useEffect, useMemo } from "react"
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

  const prev = pages[index - 1]
  const next = pages[index + 1]
  return (
    <>
      <header className="sticky top-0 z-10 border-b bg-background/80 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-5">
          <a href="#top" className="flex items-center gap-2 font-medium">
            <img src="./favicon.svg" alt="" className="size-6" /> Aegis
            <span className="text-muted-foreground">/ docs</span>
          </a>
          <Button asChild variant="outline" size="sm">
            <a href={REPO}>
              <GitFork /> GitHub
            </a>
          </Button>
        </div>
      </header>
      <div className="mx-auto grid max-w-6xl grid-cols-[minmax(0,1fr)] gap-6 px-5 py-8 lg:grid-cols-[16.5rem_minmax(0,1fr)] lg:gap-8">
        <nav aria-label="Documentation" className="min-w-0 lg:sticky lg:top-20 lg:self-start">
          <ul className="flex gap-1 overflow-x-auto pb-2 lg:flex-col lg:overflow-visible lg:pb-0">
            {pages.map((p) => (
              <li key={p.slug} className="shrink-0">
                <a
                  href={`#/docs/${p.slug}`}
                  aria-current={p.slug === page.slug ? "page" : undefined}
                  className={cn(
                    "block rounded-md px-3 py-1.5 text-sm whitespace-nowrap transition-colors duration-150",
                    p.slug === page.slug ? "bg-accent font-medium text-foreground" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {p.title}
                </a>
              </li>
            ))}
          </ul>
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
