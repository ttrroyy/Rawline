#!/bin/bash
set -e

rm -rf $DEST
mkdir -p $DEST

#### copy exe ####
cp $GITHUB_WORKSPACE/build/Rawline.exe $DEST
cp $GITHUB_WORKSPACE/build/Rawline.pdb $DEST || true

source "$(dirname "$0")/extract_core_artifact.sh"

bash "$(dirname "$0")/fetch_rulesets.sh" "$DEST/rule-sets" "$GITHUB_WORKSPACE/build/srslist.h"
