'use client';

import { useState } from 'react';

export function Copy({ text }: { text: string }) {
  const [state, setState] = useState<'Copy' | 'Copied' | 'Select and copy'>('Copy');
  return (
    <button
      type="button"
      className="copy"
      aria-live="polite"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setState('Copied');
        } catch {
          setState('Select and copy');
        }
        setTimeout(() => setState('Copy'), 2000);
      }}
    >
      {state}
    </button>
  );
}
