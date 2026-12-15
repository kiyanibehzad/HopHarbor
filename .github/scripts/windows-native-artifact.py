"""Bind the native terminal fixture to a reviewed unsigned build artifact."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from urllib.request import Request, urlopen
from zipfile import ZipFile

REPOSITORY = 'kiyanibehzad/HopHarbor'
WORKFLOW = '.github/workflows/windows-unsigned-candidate.yml'
API = f'https://api.github.com/repos/{REPOSITORY}'


def api_json(path):
    request = Request(API + path, headers={
        'Accept': 'application/vnd.github+json',
        'Authorization': 'Bearer ' + os.environ['GITHUB_TOKEN'],
    })
    with urlopen(request, timeout=30) as response:
        return json.load(response)


def select_artifact(commit, run_id, arch):
    run = api_json(f'/actions/runs/{run_id}')
    observed = (run['id'], run['head_sha'], run['head_branch'], run['event'],
                run['status'], run['conclusion'], run['path'], run['head_repository']['full_name'])
    if observed != (run_id, commit, 'main', 'workflow_dispatch', 'completed', 'success', WORKFLOW, REPOSITORY):
        raise ValueError('Expected a successful unsigned workflow dispatch for the exact main commit.')
    name = f'unsigned-review-{arch}-{commit}'
    listing = api_json(f'/actions/runs/{run_id}/artifacts?per_page=100')
    matches = [item for item in listing['artifacts'] if item['name'] == name and not item['expired']]
    if len(matches) != 1:
        raise ValueError(f'Expected one current artifact named {name}.')
    artifact = matches[0]
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', artifact.get('digest') or ''):
        raise ValueError('GitHub did not provide an SHA-256 digest.')
    if artifact['workflow_run']['id'] != run_id or artifact['workflow_run']['head_sha'] != commit:
        raise ValueError('Artifact source mismatch.')
    return {key: artifact[key] for key in ('id', 'name', 'digest', 'size_in_bytes')}


def file_sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def stage_portable(envelope, artifact, commit, tree, run_id, arch, destination):
    """Verify both published candidates, and extract only the portable ZIP."""
    if (envelope.stat().st_size != artifact['size_in_bytes']
            or 'sha256:' + file_sha256(envelope) != artifact['digest']):
        raise ValueError('Unsigned artifact envelope differs from GitHub’s digest.')
    with ZipFile(envelope) as archive:
        provenance = json.loads(archive.read('build-provenance.json'))
        expected = (commit, tree, str(run_id), arch, REPOSITORY, commit, False, True, True)
        observed = (provenance['source_commit'], provenance['source_tree'],
                    str(provenance['github']['GITHUB_RUN_ID']), provenance['architecture'],
                    provenance['github']['GITHUB_REPOSITORY'], provenance['github']['GITHUB_SHA'],
                    provenance['signing'], provenance['application_git_blobs_exact'],
                    provenance['portable_manifest_exact'])
        if observed != expected:
            raise ValueError('Unsigned build provenance does not describe the exact reviewed source.')
        version = provenance['version']
        if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
            raise ValueError('Invalid build version marker.')
        prefix = f'HopHarbor-{version}-windows-{arch}'
        name = prefix + '-portable.zip'
        setup = prefix + '-setup.exe'
        files = {name, setup, prefix + '-build.json', 'reviewed-inputs.json',
                 'sdk-verification.json', 'inno-verification.json', 'build-provenance.json', 'SHA256SUMS.txt'}
        if len(archive.namelist()) != len(files) or set(archive.namelist()) != files:
            raise ValueError('Unexpected contents of the unsigned build envelope.')
        digests = provenance['artifacts']
        if set(digests) != {name, setup} or any(not re.fullmatch(r'[0-9a-f]{64}', digest)
                                               for digest in digests.values()):
            raise ValueError('Expected SHA-256 provenance for the exact portable ZIP and Setup.')
        rows = archive.read('SHA256SUMS.txt').decode('utf-8-sig').splitlines()
        expected_rows = [f'{digest}  {filename}' for filename, digest in digests.items()]
        if sorted(rows) != sorted(expected_rows):
            raise ValueError('Unsigned build checksums differ from the ZIP and Setup provenance.')
        with archive.open(setup) as source:
            if hashlib.file_digest(source, 'sha256').hexdigest() != digests[setup]:
                raise ValueError('Setup differs from its CI provenance.')
        with archive.open(name) as source, destination.open('xb') as target:
            shutil.copyfileobj(source, target)
        expected_hash = digests[name]
        if expected_hash != file_sha256(destination):
            destination.unlink()
            raise ValueError('Portable ZIP differs from its CI provenance.')
    return {'artifact_id': artifact['id'], 'envelope_digest': artifact['digest'],
            'portable_sha256': expected_hash, 'setup_filename': setup, 'setup_sha256': digests[setup],
            'source_commit': commit, 'source_tree': tree,
            'build_run_id': run_id, 'architecture': arch, 'version': version,
            'build': provenance['build']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('select', 'stage'))
    parser.add_argument('--commit', required=True)
    parser.add_argument('--run', type=int, required=True)
    parser.add_argument('--arch', choices=('arm64', 'x64'), required=True)
    parser.add_argument('--metadata', type=Path, required=True)
    parser.add_argument('--envelopes', type=Path)
    parser.add_argument('--portable', type=Path)
    parser.add_argument('--evidence', type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{40}', args.commit) or args.run < 1:
        parser.error('Provide an exact Git commit and a positive Actions run ID.')
    if subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() != args.commit:
        parser.error('Checkout differs from the requested source commit.')
    if args.action == 'select':
        artifact = select_artifact(args.commit, args.run, args.arch)
        args.metadata.write_text(json.dumps(artifact), encoding='utf-8')
        with Path(os.environ['GITHUB_OUTPUT']).open('a', encoding='utf-8') as output:
            output.write(f'artifact_id={int(artifact["id"])}\n')
        return
    if not all((args.envelopes, args.portable, args.evidence)):
        parser.error('Stage requires --envelopes, --portable and --evidence.')
    envelopes = list(args.envelopes.iterdir())
    if len(envelopes) != 1 or not envelopes[0].is_file() or envelopes[0].suffix.lower() != '.zip':
        raise ValueError('Expected one unextracted GitHub artifact ZIP.')
    tree = subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], text=True).strip()
    receipt = stage_portable(envelopes[0], json.loads(args.metadata.read_text(encoding='utf-8')),
                             args.commit, tree, args.run, args.arch, args.portable)
    args.evidence.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
