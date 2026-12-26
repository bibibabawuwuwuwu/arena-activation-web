"""A short-lived Git working area. GitHub is the source of truth on every binding."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
from cryptography.hazmat.primitives import serialization as ser
from arena_relay import registry as rules

HOST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
ADDRESS = 'ssh://git@ssh.github.com:443/'+rules.REPO+'.git'


class Github:
    """Called serially. A failed/ambiguous push must be resolved by refetching."""
    def __init__(self,ssh_key):
        self.work=tempfile.TemporaryDirectory(prefix='arena-')
        root=Path(self.work.name)
        self.path=root/'db.git'
        secret=root/'deploy'
        with os.fdopen(os.open(secret,os.O_CREAT|os.O_WRONLY|os.O_EXCL,0o600),'wb') as handle:
            handle.write(ssh_key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.OpenSSH,ser.NoEncryption()))
        hosts=root/'hosts'
        hosts.write_text('[ssh.github.com]:443 '+HOST_KEY+'\n',encoding='ascii')
        self.address=ADDRESS
        self.branch=rules.BRANCH
        self.env={
            'PATH':os.environ['PATH'],'HOME':str(root),'GIT_CONFIG_NOSYSTEM':'1',
            'GIT_TERMINAL_PROMPT':'0','LC_ALL':'C','GIT_AUTHOR_NAME':'Arena activation',
            'GIT_AUTHOR_EMAIL':'arena@localhost.invalid','GIT_COMMITTER_NAME':'Arena activation',
            'GIT_COMMITTER_EMAIL':'arena@localhost.invalid',
            'GIT_SSH_COMMAND':shlex.join([
                'ssh','-F','/dev/null','-o','BatchMode=yes','-o','ConnectTimeout=7',
                '-o','StrictHostKeyChecking=yes','-o','IdentitiesOnly=yes','-o','HostKeyAlgorithms=ssh-ed25519',
                '-o','UserKnownHostsFile='+str(hosts),'-o','GlobalKnownHostsFile=/dev/null','-i',str(secret)])
        }
    def git(self,*args,data=b'',root=False):
        try:
            return subprocess.run(['git','-c','core.hooksPath=/dev/null',*args],
                cwd=self.path.parent if root else self.path,input=data,env=self.env,
                capture_output=True,check=True,timeout=16).stdout
        except (subprocess.SubprocessError,OSError):
            raise rules.Busy('GitHub unavailable') from None
    def read(self):
        if not (self.path/'HEAD').is_file():
            self.git('clone','--bare','--single-branch','--branch',self.branch,'--depth=1','--no-tags',
                     self.address,self.path.name,root=True)
            ref='refs/heads/'+self.branch
        else:
            self.git('fetch','--no-tags','--depth=1','origin','refs/heads/'+self.branch)
            ref='FETCH_HEAD'
        revision=self.git('rev-parse',ref).strip().decode('ascii')
        return revision,rules.decode(self.git('show',revision+':'+rules.FILE))
    def write(self,revision,codes,message):
        if not re.fullmatch('[0-9a-f]{40}',revision):
            raise rules.InvalidRegistry('revision')
        raw=rules.encode(codes)
        self.git('read-tree',revision)
        blob=self.git('hash-object','-w','--stdin',data=raw).strip().decode('ascii')
        self.git('update-index','--cacheinfo','100644',blob,rules.FILE)
        tree=self.git('write-tree').strip().decode('ascii')
        commit=self.git('commit-tree',tree,'-p',revision,'-m',message).strip().decode('ascii')
        try:
            # Ordinary fast-forward only. If another writer won, no existing state can be replaced.
            self.git('push','--quiet','origin',commit+':refs/heads/'+self.branch)
            return commit
        except rules.Busy:
            current,_=self.read()
            if current!=revision:
                raise rules.Conflict() from None
            raise
