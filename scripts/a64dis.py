#!/usr/bin/env python3
import sys, re, struct, argparse
from capstone import *
from capstone.arm64 import *

COND_BRANCH={'b','b.eq','b.ne','b.hs','b.lo','b.hi','b.ls','b.ge','b.lt','b.gt','b.le','b.mi','b.pl','b.vs','b.vc','b.al','cbz','cbnz','tbz','tbnz'}
CALL={'bl'}

def load_pe(fn):
    d=open(fn,'rb').read()
    if d[:2]==b'MZ':
        e=struct.unpack_from('<I',d,0x3c)[0]
        nsec=struct.unpack_from('<H',d,e+6)[0]; optsz=struct.unpack_from('<H',d,e+20)[0]; opt=e+24
        magic=struct.unpack_from('<H',d,opt)[0]
        base=struct.unpack_from('<Q',d,opt+24)[0] if magic==0x20b else struct.unpack_from('<I',d,opt+28)[0]
        entry=struct.unpack_from('<I',d,opt+16)[0]
        so=opt+optsz; secs=[]
        for i in range(nsec):
            name=d[so:so+8].rstrip(b'\0').decode('latin1'); vsz,va,rsz,rptr=struct.unpack_from('<IIII',d,so+8)
            secs.append((name,va,vsz,rptr,rsz,0)); so+=40
        return d,base,entry,secs
    else:
        return d,0,0,None

class Image:
    def __init__(self, fn):
        self.d,self.base,self.entry,self.secs=load_pe(fn)
        self.secmap=[]
        for name,va,vsz,rptr,rsz,ch in self.secs:
            self.secmap.append((self.base+va, self.base+va+max(vsz,rsz), rptr, rsz))
        self.text=None
        for name,va,vsz,rptr,rsz,ch in self.secs:
            if name=='.text': self.text=(self.base+va, vsz, rptr)
        self.strmap={}
        if self.secs:
            for name,va,vsz,rptr,rsz,ch in self.secs:
                if name in ('.text','.data','.rodata'):
                    seg=self.d[rptr:rptr+rsz]
                    for m in re.finditer(rb'[\x20-\x7e]{4,}', seg):
                        self.strmap[self.base+va+m.start()]=m.group().decode('latin1')
                    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', seg):
                        try: s=m.group().decode('utf-16le')
                        except: continue
                        self.strmap[self.base+va+m.start()]=s
        self.md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); self.md.detail=True
    def off2va(self,off):
        for va0,va1,rptr,rsz in self.secmap:
            if rptr<=off<rptr+rsz: return va0+(off-rptr)
        return None
    def va2off(self,va):
        for va0,va1,rptr,rsz in self.secmap:
            if va0<=va<va1: return rptr+(va-va0)
        return None
    def read(self,va,n):
        off=self.va2off(va)
        if off is None or off+n>len(self.d): return None
        return self.d[off:off+n]
    def readq(self,va):
        b=self.read(va,8); return struct.unpack('<Q',b)[0] if b else None
    def dis(self,va):
        b=self.read(va,4)
        if not b or len(b)<4: return None
        it=self.md.disasm(b,va)
        try: return next(it)
        except StopIteration: return None
    def label_for_ptr(self,q):
        if q is None: return None
        if self.base <= q < self.base+0x10000000:
            s=self.strmap.get(q)
            if s: return 'STR:%r'%s[:80]
            off=self.va2off(q)
            if off is not None:
                return 'PTR:%08x'%q
        return None
    def resolve_literal_operand(self,ins):
        # returns literal address if ins is ldr/ldp literal
        if ins.mnemonic in ('ldr','ldrb','ldrh','ldrsw','ldrsh','ldrsb','prfm') and len(ins.operands)>=2:
            op=ins.operands[1]
            if op.type==ARM64_OP_IMM:
                return op.imm
        return None
    def disasm_funcs(self, extra_starts=None):
        starts=set([self.base+self.entry])
        if extra_starts: starts.update(extra_starts)
        # First pass: discover function starts via recursive traversal from entry and requested starts
        funcs={}  # start -> list of (addr, ins, comment, next_addrs)
        work=list(starts)
        seen_starts=set()
        while work:
            st=work.pop()
            if st in seen_starts: continue
            seen_starts.add(st)
            body=[]; addr=st; steps=0; visited=set()
            # simple linear with branch enqueue; stop at ret/indirect/uncond branch after recording
            while True:
                if addr in visited or steps>20000: break
                visited.add(addr)
                ins=self.dis(addr)
                if not ins: break
                steps+=1
                comment=''
                lit=self.resolve_literal_operand(ins)
                if lit is not None and lit not in (addr,):
                    q=self.readq(lit)
                    lab=self.label_for_ptr(q)
                    if lab: comment=' ; [%08x]=%s'%(lit,lab)
                    else: comment=' ; [%08x]=%s'%(lit,hex(q) if q is not None else '?')
                # xrefs to strings in other operands? (e.g., add reg)
                mnem=ins.mnemonic
                next_addr=addr+ins.size
                body.append((addr,ins.mnemonic,ins.op_str,comment))
                if mnem=='bl':
                    t=ins.operands[0].imm
                    if t not in seen_starts: work.append(t)
                elif mnem in COND_BRANCH:
                    if mnem in ('cbz','cbnz'):
                        t=ins.operands[1].imm
                    elif mnem in ('tbz','tbnz'):
                        t=ins.operands[2].imm
                    else:
                        t=ins.operands[0].imm
                    if t not in seen_starts: work.append(t)
                    # conditional branches don't end block; continue fallthrough
                elif mnem=='b':
                    t=ins.operands[0].imm
                    if t not in seen_starts and t!=addr: work.append(t)
                    break
                elif mnem in ('ret','br','eret','brk','hlt','udf'):
                    break
                addr=next_addr
            funcs[st]=body
        return funcs

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('file'); ap.add_argument('--start',type=lambda x:int(x,16)); ap.add_argument('--end',type=lambda x:int(x,16)); ap.add_argument('--grep'); ap.add_argument('--ctx',type=int,default=30); ap.add_argument('--funcs',action='store_true'); ap.add_argument('--range',nargs=2,type=lambda x:int(x,16))
    args=ap.parse_args()
    im=Image(args.file)
    if args.range:
        a,b=args.range
        addr=a
        while addr<b:
            ins=im.dis(addr)
            if not ins: break
            comment=''
            lit=im.resolve_literal_operand(ins)
            if lit is not None:
                q=im.readq(lit); lab=im.label_for_ptr(q)
                if lab: comment=' ; [%08x]=%s'%(lit,lab)
                else: comment=' ; [%08x]=%s'%(lit,hex(q) if q else '?')
            print(f"{addr:08x}: {ins.mnemonic:8s} {ins.op_str}{comment}")
            addr+=ins.size
        return
    funcs=im.disasm_funcs()
    if args.funcs:
        for st,body in sorted(funcs.items()):
            print(f"FUNC {st:08x} ({len(body)} insns) first: {body[0][1]} {body[0][2]}")
        return
    # flatten with function markers
    all_lines=[]
    for st,body in sorted(funcs.items()):
        all_lines.append((st,f"==== FUNC {st:08x} ===="))
        for addr,mn,ops,com in body:
            all_lines.append((addr,f"{addr:08x}: {mn:8s} {ops}{com}"))
    if args.grep:
        idxs=[i for i,(a,l) in enumerate(all_lines) if re.search(args.grep,l,re.I)]
        shown=set()
        for i in idxs:
            lo=max(0,i-args.ctx); hi=min(len(all_lines),i+args.ctx)
            for j in range(lo,hi):
                if j in shown: continue
                # skip other function lines inside window? keep only same/adjacent? simpler print
                print(all_lines[j][1]); shown.add(j)
            print('---')
    else:
        for a,l in all_lines: print(l)

if __name__=='__main__': main()
