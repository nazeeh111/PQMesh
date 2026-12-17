"""Post-plan sensitivity to an arena check before starting I. Read frozen outputs."""
import csv
import json
from sim import FIELDS, MODES, OUT, TEST, channel, run, summary


def main():
    report = json.loads((OUT / 'sim.json').read_text())
    p = list(report['policies']['I'])
    p[2] = 2
    rows = []
    with (OUT / 'sim.csv').open() as src, (OUT / 'sim-fallback.csv').open('w') as dst:
        write = csv.writer(dst, lineterminator='\n').writerow
        write(['cell', 'seed', 'policy', 'mode', *FIELDS])
        for sample in csv.DictReader(src):
            if sample['policy'] != 'I':
                continue
            cell, seed = int(sample['cell']), int(sample['seed'])
            mode = sample['mode']
            env = TEST[cell]
            row = tuple(int(sample[k]) for k in FIELDS)
            if row[-1]:
                row = run(p, env, channel(seed, *env[:2]), mode)
            write([cell, seed, 'F', mode, *row])
            rows.append(row)
    result = {'all': summary(rows), **{m: summary(rows[i::4]) for i,m in enumerate(MODES)}}
    (OUT / 'sim-fallback.json').write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
