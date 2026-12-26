'use client';

import Link from 'next/link';
import Script from 'next/script';
import { useEffect, useRef, useSyncExternalStore } from 'react';

const id = 'GTM-T63F6WVW';
const key = 'analytics';

type Answer = 'yes' | 'no' | null;

const listeners = new Set<() => void>();
let answer: Answer | undefined;
let asking = false;

function read(): Answer {
  if (answer === undefined) {
    try {
      const saved = localStorage.getItem(key);
      answer = saved === 'yes' || saved === 'no' ? saved : null;
    } catch {
      answer = null;
    }
  }
  return answer;
}

function save(next: 'yes' | 'no') {
  const before = answer;
  answer = next;
  asking = false;
  try {
    localStorage.setItem(key, next);
  } catch {
    // The answer then lasts until the page is closed.
  }
  if (next === 'no') forget();
  // A tag that is already running stops only with the page.
  if (before === 'yes' && next === 'no') location.reload();
  listeners.forEach((tell) => tell());
}

/** Removes the cookies that Google Analytics set, on this host and the domains above it. */
function forget() {
  const parts = location.hostname.split('.');
  for (const cookie of document.cookie.split('; ')) {
    const name = cookie.split('=')[0];
    if (!name.startsWith('_ga')) continue;
    document.cookie = `${name}=; Max-Age=0; path=/`;
    parts.forEach((_, i) => {
      document.cookie = `${name}=; Max-Age=0; path=/; domain=${parts.slice(i).join('.')}`;
    });
  }
}

function subscribe(tell: () => void) {
  listeners.add(tell);
  return () => {
    listeners.delete(tell);
  };
}

/**
 * Asks before counting visits. Google Tag Manager loads only after a yes, and only on the live site, so that previews
 * and local builds don't count as visits.
 */
export function Analytics({ live }: { live: boolean }) {
  const view = useSyncExternalStore(
    subscribe,
    () => `${read()} ${asking}`,
    () => 'server',
  );
  const banner = useRef<HTMLElement>(null);
  const reopened = view.endsWith('true');
  useEffect(() => {
    if (reopened) banner.current?.focus();
  }, [reopened]);

  return (
    <>
      {live && view.startsWith('yes') && (
        <>
          <Script id="gtm-start">{`
            window.dataLayer = window.dataLayer || [];
            function gtag(){dataLayer.push(arguments);}
            gtag('js', new Date());
          `}</Script>
          <Script src={`https://www.googletagmanager.com/gtm.js?id=${id}`} />
        </>
      )}
      {(view.startsWith('null') || reopened) && (
        <section className="consent" aria-label="Analytics cookies" ref={banner} tabIndex={-1}>
          <p>
            May we count your visit with Google Analytics? It sets cookies.{' '}
            <Link href="/docs/security/what-leaves-your-machine#this-website">Details</Link>
          </p>
          <div>
            <button type="button" onClick={() => save('no')}>
              Decline
            </button>
            <button type="button" onClick={() => save('yes')}>
              Accept
            </button>
          </div>
        </section>
      )}
    </>
  );
}

/** Opens the question again, to change the answer. */
export function CookieChoice() {
  return (
    <button
      type="button"
      className="cookie-choice"
      onClick={() => {
        asking = true;
        listeners.forEach((tell) => tell());
      }}
    >
      Cookie choice
    </button>
  );
}
