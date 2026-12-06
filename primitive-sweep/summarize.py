import json, collections, re, sys
c=collections.Counter(); ex={}
for f in sys.argv[1:]:
  for l in open(f):
    r=json.loads(l); m=re.match(r'R (\d+) (\S+) (.*)',r['line'])
    if m.group(2) in ('timeout',): continue
    msg=m.group(3).strip('"').replace('\\n','\n')
    first=msg.split('\n')[0]
    key=(m.group(2), r['prim'], re.sub(r'given: .*','',first)[:90])
    c[key]+=1; ex.setdefault(key,(m.group(1), msg[:200].replace('\n',' | ')))
for k,v in sorted(c.items()):
    print(v,k[0],k[1],'#',ex[k][0],'|',ex[k][1])
