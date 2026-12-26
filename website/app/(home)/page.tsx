import type { Metadata } from 'next';
import Link from 'next/link';
import { CookieChoice } from '@/components/analytics';
import { Copy } from '@/components/home/copy';
import { Install } from '@/components/home/install';
import { Model } from '@/components/home/model';
import { Verdicts } from '@/components/home/verdicts';
import { gitConfig, openGraph } from '@/lib/shared';
import './home.css';

export const metadata: Metadata = { alternates: { canonical: '/' }, openGraph: { ...openGraph, url: '/' } };

const repo = `https://github.com/${gitConfig.user}/${gitConfig.repo}`;

const run = `heawood sync --profile my-profile
heawood audit`;

const commands = [
  { name: 'sync', page: 'sync', does: 'Reads an account with read-only calls and saves one snapshot file on your machine.' },
  { name: 'audit', page: 'audit', does: 'Shows what is wrong now: each finding with its path and a fix. Works offline.' },
  { name: 'audit --agents', page: 'audit', does: 'Shows every tool and data store that each AI agent can reach.' },
  { name: 'diff', page: 'diff', does: 'Shows only what a Terraform plan or an AWS command would newly open.' },
  { name: 'hook', page: 'hook', does: 'Checks each command Claude Code is about to run, and stops the ones that open a path.' },
  { name: 'mcp', page: 'mcp', does: 'Lets any MCP client ask what a command would expose, or what a resource can reach.' },
  { name: 'dashboard', page: 'dashboard', does: 'Draws the attack graph in your browser, on this machine only.' },
];

export default function HomePage() {
  return (
    <main className="home">
      <Model>
        <section data-stop className="stop stop-first">
          <div className="stop-text">
            <h1>In the cloud, everything is next door.</h1>
            <p className="lead">
              One open port, one role and one bucket can add up to a way in. Heawood finds the paths from the internet or an AI
              agent to your data, and the ones a change would open before you make it.
            </p>
            <p className="actions">
              <Link href="/docs/quickstart" className="button">
                Check your account
              </Link>
              <Link href="/docs" className="quiet">
                Read the docs
              </Link>
            </p>
            <p className="small">Open source. Reads AWS, changes nothing, and runs on your machine.</p>
            <ol className="hero-steps">
              <li>
                <Install title="1. Install" />
              </li>
              <li className="get">
                <div className="get-head">
                  <p>2. Run</p>
                </div>
                <div className="get-command">
                  <code tabIndex={0} aria-label="Commands to run Heawood">
                    {run}
                  </code>
                  <Copy text={run} />
                </div>
              </li>
            </ol>
          </div>
        </section>

        <section data-stop className="stop">
          <div className="stop-text">
            <h2>A plan adds a web server.</h2>
            <p>It is a small machine with SSH open, so that someone can log in and set it up.</p>
            <p className="edge">
              internet <span>reaches on 22/tcp</span> web
            </p>
          </div>
        </section>

        <section data-stop className="stop">
          <div className="stop-text">
            <h2>The server has a role.</h2>
            <p>Whoever gets into the machine can use the role’s permissions too.</p>
            <p className="edge">
              web <span>runs as</span> web role
            </p>
          </div>
        </section>

        <section data-stop className="stop">
          <div className="stop-text">
            <h2>The role can read a bucket.</h2>
            <p>The app needs that. Now the internet is three steps from your customers’ data.</p>
            <p className="edge">
              web role <span>can read</span> acme-customer-data
            </p>
          </div>
        </section>

        <section data-stop className="stop">
          <div className="stop-text">
            <h2>Heawood says so before you apply.</h2>
            <figure className="terminal">
              <pre tabIndex={0} aria-label="Output of heawood diff">
                <code>
                  <b>heawood diff --plan tfplan.json</b>
                  {`

Newly opened paths:

  internet
  └─ reaches on 22/tcp ─▶ web (instance)
     └─ runs as ─▶ web (role)
        └─ can read ─▶ acme-customer-data (bucket)`}
                </code>
              </pre>
              <figcaption>Part of the real output, from the plan in Heawood’s own tests.</figcaption>
            </figure>
            <p>
              <Link href="/docs/commands/diff">Check a Terraform plan</Link>
            </p>
          </div>
        </section>
      </Model>

      <section className="band" aria-labelledby="agents">
        <div className="inner">
          <h2 id="agents">Your coding agent gets an answer before it acts.</h2>
          <p className="intro">
            As a Claude Code hook, Heawood checks each command against your account first. Pick one to see what it really answers.
          </p>
          <Verdicts />
          <p>
            <Link href="/docs/guides/claude-code">Set up the hook</Link>
          </p>
        </div>
      </section>

      <section className="plain" aria-labelledby="commands">
        <div className="inner">
          <h2 id="commands">One snapshot, many questions.</h2>
          <ul className="commands">
            {commands.map((c) => (
              <li key={c.name}>
                <Link href={`/docs/commands/${c.page}`}>
                  <code>{c.name}</code>
                  <span>{c.does}</span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="band" aria-labelledby="private">
        <div className="inner split">
          <div>
            <h2 id="private">Your account stays on your machine.</h2>
            <p>Heawood has no service of its own and no telemetry. The snapshot is a file that only you can read.</p>
            <p>
              <Link href="/docs/security/what-leaves-your-machine">See exactly what is sent, and when</Link>
            </p>
          </div>
          <dl>
            <div>
              <dt>It reads</dt>
              <dd>Configuration: networks, workloads, identities, policies and the names of your data stores.</dd>
            </div>
            <div>
              <dt>It never reads</dt>
              <dd>Secret values or what is inside your buckets.</dd>
            </div>
            <div>
              <dt>It never changes</dt>
              <dd>Anything. Every fix is a command for you to look at and run.</dd>
            </div>
          </dl>
        </div>
      </section>

      <section className="plain" aria-labelledby="start">
        <div className="inner split">
          <div>
            <h2 id="start">Try it on one account.</h2>
            <p>
              You need an AWS profile that can only read. On Windows? See <Link href="/docs/installation">how to install it</Link>.
            </p>
            <p>
              Heawood is in alpha and supports AWS today. The docs explain{' '}
              <Link href="/docs/security/limits">what it covers</Link>.
            </p>
          </div>
          <ol className="steps">
            <li>
              <h3>Install Heawood</h3>
              <Install />
            </li>
            <li>
              <h3>Read the account, then see what is wrong</h3>
              <div className="terminal run">
                <pre tabIndex={0} aria-label="Commands to run Heawood">
                  <code>{run}</code>
                </pre>
                <Copy text={run} />
              </div>
            </li>
          </ol>
        </div>
      </section>

      <footer className="foot">
        <div className="inner">
          <p>The account in the model is made up. The path through it is the one that Heawood finds in its own test plan.</p>
          <nav aria-label="Footer">
            <Link href="/docs">Docs</Link>
            <a href={repo}>GitHub</a>
            <a href={`${repo}/blob/${gitConfig.branch}/LICENSE`}>Apache 2.0 licence</a>
            <CookieChoice />
          </nav>
        </div>
      </footer>
    </main>
  );
}
