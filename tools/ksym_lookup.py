import os
import json, sys, re
ks=json.load(open(os.environ.get('KALLSYMS_JSON', 'kallsyms.json')))
print('entries',len(ks))
for pat in sys.argv[1:]:
    r=re.compile(pat)
    hits=sorted((v['addr'],k) for k,v in ks.items() if r.search(k))
    print('==',pat,len(hits))
    for a,k in hits[:80]:
        print(f'  {k:40s} {a:#x} off={a-0xffffff8008080000:#x}')