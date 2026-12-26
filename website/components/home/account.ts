/** The sample account in the model: the same kinds of things, joined in the same ways, as in Heawood's graph. */

export type Kind =
  | 'internet'
  | 'load balancer'
  | 'instance'
  | 'container'
  | 'function'
  | 'role'
  | 'agent'
  | 'gateway'
  | 'tool'
  | 'database'
  | 'secret'
  | 'bucket';

export interface Thing {
  id: string;
  name: string;
  kind: Kind;
  x: number;
  z: number;
}

export interface Link {
  from: string;
  to: string;
  verb: string;
  /** Where the route turns, as an x position. Without it the route turns half way. */
  turn?: number;
}

export const things: Thing[] = [
  { id: 'internet', name: 'internet', kind: 'internet', x: -11, z: -0.8 },
  { id: 'lb', name: 'shop', kind: 'load balancer', x: -6, z: -3.6 },
  { id: 'web', name: 'web', kind: 'instance', x: -6, z: 2.2 },
  { id: 'api', name: 'api', kind: 'container', x: -2.2, z: -3.6 },
  { id: 'reports', name: 'reports', kind: 'function', x: -2.2, z: -0.5 },
  { id: 'api-role', name: 'api', kind: 'role', x: 2.2, z: -3.6 },
  { id: 'reports-role', name: 'reports', kind: 'role', x: 2.2, z: -0.5 },
  { id: 'web-role', name: 'web', kind: 'role', x: 2.2, z: 2.2 },
  { id: 'agent-role', name: 'support-agent', kind: 'role', x: 2.2, z: 5.8 },
  { id: 'agent', name: 'support-agent', kind: 'agent', x: -6, z: 5.8 },
  { id: 'gateway', name: 'support', kind: 'gateway', x: -3.6, z: 7.6 },
  { id: 'tool', name: 'send-email', kind: 'tool', x: -0.9, z: 7.6 },
  { id: 'orders', name: 'orders', kind: 'database', x: 7, z: -3.6 },
  { id: 'key', name: 'payments-key', kind: 'secret', x: 7, z: -0.5 },
  { id: 'customers', name: 'acme-customer-data', kind: 'bucket', x: 7, z: 2.2 },
  { id: 'exports', name: 'exports', kind: 'bucket', x: 7, z: 5.8 },
];

export const links: Link[] = [
  { from: 'internet', to: 'web', verb: 'reaches on 22/tcp', turn: -8.6 },
  { from: 'web', to: 'web-role', verb: 'runs as' },
  { from: 'web-role', to: 'customers', verb: 'can read' },
  { from: 'internet', to: 'lb', verb: 'reaches on 443/tcp', turn: -8.6 },
  { from: 'lb', to: 'api', verb: 'reaches on 8080/tcp' },
  { from: 'api', to: 'api-role', verb: 'runs as' },
  { from: 'api-role', to: 'orders', verb: 'can read' },
  { from: 'api-role', to: 'key', verb: 'can read', turn: 4 },
  { from: 'reports', to: 'reports-role', verb: 'runs as' },
  { from: 'reports-role', to: 'customers', verb: 'can read', turn: 4.8 },
  { from: 'agent', to: 'gateway', verb: 'calls', turn: -4.9 },
  { from: 'gateway', to: 'tool', verb: 'calls' },
  { from: 'agent', to: 'agent-role', verb: 'runs as' },
  { from: 'agent-role', to: 'exports', verb: 'can delete' },
];

/** The story's path is the first three links. The plan adds this machine, so the first two don't exist before it. */
export const pathLength = 3;
export const added = 'web';

const isEnd = (kind: Kind) => kind === 'bucket' || kind === 'database' || kind === 'secret' || kind === 'tool';
export const thing = (id: string) => things.find((t) => t.id === id)!;

/** Every path from a thing to data and tools or, for something that is an end itself, every path to it. */
export function trace(id: string): Link[][] {
  const back = isEnd(thing(id).kind);
  const paths: Link[][] = [];
  const walk = (at: string, path: Link[]) => {
    const next = links.filter((l) => (back ? l.to : l.from) === at && l.from !== added && l.to !== added);
    if (next.length === 0 && path.length > 0) paths.push(path);
    for (const link of next) walk(back ? link.from : link.to, back ? [link, ...path] : [...path, link]);
  };
  walk(id, []);
  return paths;
}
