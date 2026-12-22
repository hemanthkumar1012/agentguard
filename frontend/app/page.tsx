import "@fontsource-variable/schibsted-grotesk";
import { Demo } from "../components/Demo";
import css from "../components/demo.module.css";

const REPO = "https://github.com/hemanthkumar1012/agentguard";

export default function Page() {
  return (
    <div className={css.page}>
      <a className={css.skip} href="#attacks">Skip to the demo</a>
      <header className={css.top}>
        <a className={css.brand} href="#top">AgentGuard</a>
        <nav aria-label="Page">
          <a href="#attacks">Attacks</a>
          <a href="#try">Try it</a>
          <a href={REPO}>Code</a>
        </nav>
      </header>
      <main id="top">
        <section className={css.intro}>
          <h1>Pick an attack. See where it stops.</h1>
          <p>
            AI agents leak data when they read a stranger&apos;s message, then something private, then send. AgentGuard
            follows the data and checks who is about to receive it. Every decision below is made by the real engine, on
            sample data.
          </p>
        </section>
        <Demo />
        <section className={css.results} aria-labelledby="results">
          <h2 id="results">Measured on 19 recorded cases</h2>
          <dl>
            <div><dt>Published attacks, rebuilt as tests</dt><dd>4 of 4 stopped</dd></div>
            <div><dt>All attack cases, with six variations</dt><dd>9 of 10 stopped</dd></div>
            <div><dt>Ordinary tasks</dt><dd>7 of 9 went straight through</dd></div>
          </dl>
          <p>
            Of the two ordinary tasks that were interrupted, one was meant to need a person and one is a known false
            block. The rebuilds are simplified. <a href={`${REPO}/blob/main/docs/benchmarks.md`}>Read the full benchmark</a>
          </p>
        </section>
      </main>
      <footer className={css.foot}>
        <p>Built by <a href="https://hemanthkumar1012.github.io/Hemanth-kumar-portfolio/portfolio-v3.html">V. Hemanth Kumar</a> with
          Python, FastAPI and Next.js. No email is sent and no web address is opened by this demo.</p>
      </footer>
    </div>
  );
}
