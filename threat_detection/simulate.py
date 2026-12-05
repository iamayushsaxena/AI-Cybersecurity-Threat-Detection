"""Offline record generation. No sockets, packets, payloads, or target systems."""
import argparse
from pathlib import Path
import numpy as np
import pandas as pd

# Parameters describe artificial distributions, NOT attack execution recipes.
# Benign and suspicious distributions deliberately overlap.
PROFILES = {
    'normal_web': (0, 0.35, 12, 0.9, 450, 650),
    'normal_dns': (0, 0.07, 2, 0.9, 90, 170),
    'normal_bulk': (0, 4.0, 65, 0.7, 600, 750),
    'normal_failed': (0, 0.12, 3, 0.22, 100, 80),
    'scan_like': (1, 0.09, 3, 0.16, 90, 85),
    'flood_like': (1, 0.30, 55, 0.23, 190, 130),
    'unusual_transfer': (1, 3.0, 55, 0.5, 950, 220),
}


def generate(seed=42, episodes=180, rows_per_episode=50, prefix='train'):
    if episodes < 1 or rows_per_episode < 1:
        raise ValueError('episodes and rows must be positive')
    rng = np.random.default_rng(seed)
    records = []
    start = pd.Timestamp('2025-01-01', tz='UTC')
    for g in range(episodes):
        # Shared episode effect creates correlated records. Split by episode.
        scale = rng.lognormal(0, 0.32)
        prevalence = rng.uniform(0.06, 0.30)
        for i in range(rows_per_episode):
            if rng.random() < prevalence:
                name = rng.choice(['scan_like', 'flood_like', 'unusual_transfer'])
            else:
                name = rng.choice(['normal_web', 'normal_dns', 'normal_bulk', 'normal_failed'], p=[.42,.25,.17,.16])
            label, dur, pkts, reply, srcsize, dstsize = PROFILES[name]
            n = max(1, int(rng.lognormal(np.log(pkts*scale), .75)))
            m = max(0, int(n*reply*rng.lognormal(0, .7)))
            protocol = rng.choice(['tcp','udp'], p=[.78,.22] if name != 'normal_dns' else [.12,.88])
            service = rng.choice(['http','dns','-','ssh'], p=[.16,.67,.15,.02] if name=='normal_dns' else [.45,.12,.32,.11])
            state = rng.choice(['fin','con','int','req'], p=[.35,.35,.20,.10] if m else [.08,.10,.57,.25])
            records.append(dict(flow_id=f'{prefix}-{g:04d}-{i:04d}', episode=f'{prefix}-{g:04d}',
                timestamp=(start+pd.Timedelta(seconds=g*600+i)).isoformat(),
                dur=round(float(rng.lognormal(np.log(dur*scale), .9)),6),
                spkts=n,dpkts=m,sbytes=max(n,int(n*srcsize*rng.lognormal(0,.65))),
                dbytes=max(m,int(m*dstsize*rng.lognormal(0,.65))),
                proto=protocol,service=service,state=state,label=label,scenario=name))
    return pd.DataFrame(records)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',default='data/synthetic.csv'); p.add_argument('--seed',type=int,default=42)
    p.add_argument('--episodes',type=int,default=180); p.add_argument('--rows',type=int,default=50)
    p.add_argument('--prefix',default='train'); p.add_argument('--unlabeled',action='store_true')
    a=p.parse_args(); df=generate(a.seed,a.episodes,a.rows,a.prefix)
    if a.unlabeled: df=df.drop(columns=['label','scenario'])
    path=Path(a.out); path.parent.mkdir(parents=True,exist_ok=True); df.to_csv(path,index=False)
    print(f'Wrote {len(df)} offline records to {path}')

if __name__=='__main__': main()
