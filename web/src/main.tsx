import "@fontsource-variable/geist"
import "@fontsource-variable/geist-mono"
import { StrictMode, useEffect, useState } from "react"
import { createRoot } from "react-dom/client"
import App from "./App"
import "./index.css"
import { Docs, slugFromHash } from "./sections/docs"

/** The landing page and the docs share one page, told apart by the address hash. */
function Root() {
  const [hash, setHash] = useState(window.location.hash)
  useEffect(() => {
    const update = () => setHash(window.location.hash)
    window.addEventListener("hashchange", update)
    return () => window.removeEventListener("hashchange", update)
  }, [])
  const slug = slugFromHash(hash)
  return slug ? <Docs slug={slug} /> : <App />
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
)
