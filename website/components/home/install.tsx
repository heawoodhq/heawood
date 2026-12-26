'use client';

import { useId, useState } from 'react';
import { Copy } from './copy';

const ways = [
  { name: 'Homebrew', command: 'brew install heawoodhq/tap/heawood' },
  { name: 'curl', command: 'curl -fsSL https://www.heawoodhq.com/install.sh | sh' },
];

/** The install command, with a choice of how to install. A title goes beside the choice. */
export function Install({ title }: { title?: string }) {
  const group = useId();
  const [chosen, setChosen] = useState(ways[0]);
  return (
    <div className="get">
      <div className="get-head">
        {title && <p>{title}</p>}
        <fieldset>
          <legend className="sr-only">Install with</legend>
          {ways.map((way) => (
            <label key={way.name}>
              <input type="radio" name={group} checked={way === chosen} onChange={() => setChosen(way)} />
              <span>{way.name}</span>
            </label>
          ))}
        </fieldset>
      </div>
      <div className="get-command">
        <code tabIndex={0} aria-label="Install command">
          {chosen.command}
        </code>
        <Copy key={chosen.name} text={chosen.command} />
      </div>
    </div>
  );
}
