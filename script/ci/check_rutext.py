# Every Russian line of the interface needs its English in res/translations/ru_en.json, or an English user sees Russian.
# Usage: python3 script/ci/check_rutext.py (from the repository's root)
import json
import os
import re
import sys

d=json.load(open('res/translations/ru_en.json', encoding='utf8'))
cyr=re.compile('[а-яА-ЯёЁ]')
lit=r'"(?:[^"\\\n]|\\.)*"'
seq=re.compile(r'(?:%s)(?:\s*(?:%s))*'%(lit,lit))
bad={}
# Not interface text: words looked for in logs and release notes, keyboard letters.
ignored={'DTLS ОК','[DTLS] Соединение установлено','[ПРЯМОЙ]','[DTLS] Рукопожатие','Креды OK','Первые креды','Запрос кредов','Smart Captcha решена',
         'что нового','изменени','контрольн','установк','скачать','[капча]'}
for root in ('src','include'):
  for dp,_,fs in os.walk(root):
    for f in fs:
      if not f.endswith(('.cpp','.h','.hpp')) or '_test' in f or 'Tour' in f or f == 'GlobalHotkeysX11.cpp': continue
      p=os.path.join(dp,f).replace('\\','/'); t=open(p,encoding='utf8',errors='replace').read()
      t2=re.sub(r'(?m)^\s*//.*$','',t)
      for m in seq.finditer(t2):
        s=''
        for x in re.findall(lit,m[0]):
          x=x[1:-1]; x=x.replace('\\n','\n').replace('\\"','"').replace('\\t','\t').replace("\\\\","\\"); s+=x
        if cyr.search(s) and s not in d and s not in ignored: bad.setdefault(s,p)
for s,p in bad.items(): print(p.split('/')[-1],'|',s[:220].replace('\n','\\n'))
sys.exit(1 if bad else 0)
