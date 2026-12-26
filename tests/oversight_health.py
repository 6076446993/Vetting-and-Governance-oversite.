import subprocess as sp, itertools, tempfile, os, textwrap, sys
from pathlib import Path
workflow=Path('.github/workflows/independent-oversight.yml').read_text()
def job(name):
    import re
    block=workflow.split('\n  '+name+':\n',1)[1]
    return re.split(r'\n  [a-z][a-z-]+:\n',block,1)[0]
def script(name,label):
    section=job(name).split('      - name: '+label+'\n',1)[1]
    return textwrap.dedent(section.split('        run: |\n',1)[1].split('\n      - ',1)[0])
gate=script('evidence-health','Require independently archived review evidence')
assert 'needs: [oversight, evidence-health]' in job('return-vetted-data')
assert "needs.evidence-health.result == 'success'" in job('return-vetted-data')
for states in itertools.product(['success','skipped','failure','cancelled'],repeat=3):
 for flag in ['true','false','','unknown']:
    env=dict(zip(['AUDIT','TESTS','ARCHIVE'],states),CRITICAL=flag)
    ok=sp.run(['bash','-eu','-o','pipefail','-c',gate],env=env,stdout=sp.PIPE).returncode==0
    assert ok==(states==('success',)*3 and flag=='false')
print('256 evidence checks passed')
stop=script('emergency-stop','Disable the complete Crucible organism immediately')
with tempfile.TemporaryDirectory() as d:
 p=Path(d)
 # No external curl in PATH. Only a disposable mock and jq.
 (p/'jq').symlink_to('/usr/bin/jq')
 (p/'curl').write_text("""#!/bin/bash
[[ "$*" == *The-Crucible* ]] && mode="$A" || mode="$B"
if [[ "$*" == *PUT* ]]; then echo attempt >> "$LOG"; [[ "$mode" != error ]]; exit $?; fi
case "$mode" in
disabled) echo '{"enabled":false}';;
enabled) echo '{"enabled":true}';;
bad) echo '{"enabled":"false"}';;
error) exit 22;;
esac
""")
 (p/'curl').chmod(0o700)
 for a,b in itertools.product(['disabled','enabled','bad','error'],repeat=2):
    out=p/'out'; log=p/'log';out.write_text('');log.write_text('')
    r=sp.run(['/bin/bash','-eo','pipefail','-c',stop],env=dict(PATH=d,A=a,B=b,LOG=str(log),CONTROL_TOKEN='mock',GITHUB_OUTPUT=str(out)),capture_output=True)
    assert log.read_text().count('attempt')==2
    assert (r.returncode==0)==(a==b=='disabled')
    for name,mode in [('The_Crucible',a),('Learning_Worker',b)]:
        assert name+'='+('disabled' if mode=='disabled' else 'unverified') in out.read_text()
 print('16 containment checks passed')
import datetime,base64,json
step=script('return-vetted-data','Recheck evidence before publication')
code=step.split("<<'PYTHON'\n")[1].split('\nPYTHON')[0]
for seconds,worker,independent,action,expected in [(10,'w',True,'NONE',True),(901,'w',True,'NONE',False),(-90,'w',True,'NONE',False),(1,'v',True,'NONE',False),(1,'w',False,'NONE',False),(1,'w',True,'STOP',False)]:
    stamp=datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(seconds=seconds)
    doc=dict(reviewEvidence=dict(custody='success',preArchive='complete'),generatedAt=stamp.isoformat(),independent=independent,oversight=dict(state='passed',action=action,severity='none'),learningWorkerCommit=worker,crucibleCommit='c')
    env=dict(CORE='c',WORKER='w',REPORT=base64.b64encode(json.dumps(doc).encode()).decode(),PATH=os.environ['PATH'])
    result=sp.run([sys.executable,'-c',code],env=env,capture_output=True)
    assert (result.returncode==0)==expected
print('6 publication checks passed')
preserve=script('oversight','Preserve the original oversight report as an additive job output')
record=preserve.split("<<'PYTHON'\n")[1].split('\nPYTHON')[0]
with tempfile.TemporaryDirectory() as d:
    f=Path(d)/'oversight-report.json'
    for status in ('success','failure','skipped','cancelled',''):
        for critical in (True,False):
            report={'oversight':dict(state='failed' if critical else 'passed',action='STOP' if critical else 'NONE',severity='critical' if critical else 'none')}
            f.write_text(json.dumps(report))
            sp.run([sys.executable,'-c',record],cwd=d,env=dict(CUSTODY=status,AUDIT_OUTCOME='success',BEFORE_ARCHIVE='success'),check=True,capture_output=True)
            result=json.loads(f.read_text())
            assert result['oversight']==report['oversight']
            assert result['reviewEvidence']['custody']==(status or 'unknown')
            assert (result['reviewEvidence']['preArchive']=='complete')==(status=='success' and not critical)
print('10 archive outcome checks passed')
