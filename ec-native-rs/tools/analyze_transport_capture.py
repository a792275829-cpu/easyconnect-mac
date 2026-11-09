#!/usr/bin/env python3
import re,json,bisect,statistics,argparse
from pathlib import Path
from collections import defaultdict
ap=argparse.ArgumentParser(description='Analyze header-only inner/outer TCP traces; relay timing is a framing-based estimate.')
ap.add_argument('directory',type=Path)
args=ap.parse_args()
p=args.directory
meta=json.loads((p/'metadata.json').read_text())
gateway=meta['gateway'];destination=meta['destination']
rx=re.compile(r'^(\d+\.\d+) IP ([\d.]+) > ([\d.]+): Flags \[([^]]*)\], (.*), length (\d+)')
def parse(file):
 out=[]
 for line in file.read_text().splitlines():
  m=rx.match(line)
  if not m:continue
  rest=m[5];seq=re.search(r'\bseq (\d+)(?::(\d+))?',rest);ack=re.search(r'\back (\d+)',rest);opts=re.search(r'options \[([^]]*)\]',rest);win=re.search(r'\bwin (\d+)',rest)
  out.append(dict(t=float(m[1]),src=m[2],dst=m[3],flags=m[4],seq=int(seq[1]) if seq else None,end=int(seq[2]) if seq and seq[2] else None,ack=int(ack[1]) if ack else None,length=int(m[6]),opts=opts[1] if opts else '',win=int(win[1]) if win else None,line=line))
 return out
inner=parse(p/'inner.txt');outer=parse(p/'outer.txt')
flows=defaultdict(list)
for x in outer: flows[(x['src'],x['dst'])].append(x)
print('OUTER FLOWS')
for key,v in flows.items(): print(key,'packets',len(v),'bytes',sum(x['length'] for x in v))
key=max((k for k in flows if k[0].startswith(gateway+'.')),key=lambda k:sum(x['length'] for x in flows[k]));down=[x for x in flows[key] if x['length'] and x['seq'] is not None]
base=down[0]['seq'];prefix=base;pending=[];events=[];blocked=None;episodes=[];seen=[];overlap=0;ooopackets=0
for x in down:
 s,e=x['seq'],x['end'];new=max(0,e-s)
 # union overlap against disjoint prior ranges
 overlap+=sum(max(0,min(e,b)-max(s,a)) for a,b in seen)
 merged=[]
 for a,b in sorted(seen+[(s,e)]):
  if merged and a<=merged[-1][1]:merged[-1]=(merged[-1][0],max(b,merged[-1][1]))
  else:merged.append((a,b))
 seen=merged
 if s>prefix:
  ooopackets+=1
  if blocked is None:blocked={'start':x['t'],'missing_start':prefix,'first_later_seq':s}
 pending.append((s,e));pending.sort()
 old=prefix;remaining=[]
 for a,b in pending:
  if a<=prefix:prefix=max(prefix,b)
  else:remaining.append((a,b))
 pending=remaining
 if prefix>old:events.append((prefix,x['t']))
 if blocked and not pending:
  blocked.update(end=x['t'],duration=x['t']-blocked['start'],resolved_prefix=prefix);episodes.append(blocked);blocked=None
print('DOWN',key,'data packets',len(down),'repeated byte overlap',overlap,'out of order packets',ooopackets,'episodes longest',sorted(episodes,key=lambda x:-x['duration'])[:8])

def optlen(opts):
 n=0
 for o in opts.split(','):
  o=o.strip()
  if not o:continue
  if o in ['nop','eol']:n+=1
  elif o.startswith('mss '):n+=4
  elif o=='sackOK':n+=2
  elif o.startswith('wscale '):n+=3
  elif o.startswith('TS '):n+=10
  elif o.startswith('sack '):n+=2+8*int(re.match(r'sack (\d+)',o)[1])
  else: raise ValueError(o)
 return ((n+3)//4)*4
inc=[x for x in inner if x['src']==destination+'.443']
handshake_bytes=162 if len(down)>1 and down[0]['length']==122 and down[1]['length']==40 else 0
boundary=base+handshake_bytes;ends=[x[0] for x in events];mapping=[]
# Exclude the tail at/after the first standalone 88-byte control candidate.
# This keeps relay estimates independent of an unobserved keepalive frame's bytes.
control_times=[x['t'] for x in down if x['length']==88]
cutoff=min(control_times) if control_times else float('inf')
for i,x in enumerate(inc):
 frame=12+20+20+optlen(x['opts'])+x['length'];boundary+=frame;j=bisect.bisect_left(ends,boundary)
 if j<len(events) and x['t']<cutoff:
  mapped=events[j][1];delta=x['t']-mapped
  mapping.append(dict(i=i,time=x['t'],frame=frame,stream_end=boundary,outer_prefix_time=mapped,relay_ms=round(delta*1000,3)))
print('MAP', 'packets',len(inc),'framed bytes',boundary-base,'captured contiguous outer bytes',prefix-base,'tail discrepancy',prefix-boundary)
print('map sample',mapping[:12]);v=[x['relay_ms'] for x in mapping];print('relay ms min median max', min(v),statistics.median(v),max(v),'negative count',sum(x<-.1 for x in v));print('largest relay estimates',sorted(mapping,key=lambda x:-x['relay_ms'])[:5])
# Find inner data silence and inspect outer activity during it.
print('INNER DATA GAPS')
data=[x for x in inc if x['length']]
for a,b in sorted(zip(data,data[1:]),key=lambda ab:ab[1]['t']-ab[0]['t'],reverse=True)[:8]:
 within=[x for x in down if a['t']<x['t']<b['t']]
 print(round(b['t']-a['t'],6),'seconds at',a['t'],b['t'],'outer packets during',len(within),'outerbytes',sum(x['length'] for x in within))
result={'outer_downlink':key,'outer_downlink_data_packets':len(down),'outer_downlink_repeated_bytes':overlap,'outer_downlink_out_of_order_packets':ooopackets,'outer_gap_episodes':episodes,'mapping':mapping,'mapping_tail_discrepancy_bytes':prefix-boundary,'mapping_packet_count':len(mapping),'mapping_handshake_bytes_skipped':handshake_bytes,'mapping_note':'IPCP framing-based estimate; estimates at/after first standalone 88-byte control candidate excluded; no TCP payload decoded','outer_sack_acks':sum('sack ' in x['opts'] for x in flows.get((key[1],key[0]),[])),'mapping_relay_ms':{'min':min(v),'median':statistics.median(v),'max':max(v),'negative_count':sum(x<-.1 for x in v)}}
# BPF capture order is not proof of TCP acceptance. A captured segment can
# still be discarded before the socket consumes it. Confirm gaps with the
# receiver's cumulative ACK/SACK state, ignoring DSACK blocks below the ACK.
ack_rows = [x for x in flows.get((key[1], key[0]), []) if x['ack'] is not None]
receiver_gaps = []
receiver_pending = None
valid_sack_count = 0
for x in ack_rows:
    ack = x['ack']
    if receiver_pending and ack >= receiver_pending['target']:
        receiver_pending.update(end=x['t'], duration=x['t']-receiver_pending['start'])
        receiver_gaps.append(receiver_pending)
        receiver_pending = None
    blocks = [(int(a), int(b)) for a, b in re.findall(r'\{(\d+):(\d+)\}', x['opts']) if int(b) > ack]
    if blocks:
        valid_sack_count += 1
        target = max(b for a, b in blocks)
        if receiver_pending is None:
            receiver_pending = {'start': x['t'], 'ack': ack, 'target': target}
        else:
            receiver_pending['target'] = max(receiver_pending['target'], target)
ack_progress = []
last_ack = -1
for x in ack_rows:
    if x['ack'] > last_ack:
        ack_progress.append((x['ack'], x['t']))
        last_ack = x['ack']
ack_ends = [x[0] for x in ack_progress]
ack_relay = []
for x in mapping:
    j = bisect.bisect_left(ack_ends, x['stream_end'])
    if j < len(ack_progress):
        ack_relay.append((x['time']-ack_progress[j][1])*1000)
result.update(receiver_reported_gap_episodes=receiver_gaps,
              receiver_reported_gap_pending=receiver_pending,
              receiver_reported_sack_gap_acks=valid_sack_count,
              ack_to_inner_mapping_ms={'median': statistics.median(ack_relay) if ack_relay else None,
                                       'max': max(ack_relay, default=0),
                                       'min': min(ack_relay, default=0),
                                       'note': 'May be negative due to delayed ACKs; framing limitations still apply.'},
              wire_order_caution='Raw capture order does not establish TCP acceptance. Use receiver-reported ACK/SACK gaps to diagnose blocked delivery.')
print('RECEIVER SACK gaps', len(receiver_gaps), 'maximum seconds', max((x['duration'] for x in receiver_gaps), default=0))

(p/'analysis.json').write_text(json.dumps(result,indent=2)+'\n')
