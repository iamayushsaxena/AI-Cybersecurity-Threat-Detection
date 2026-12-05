"""Fit two baselines, choose on validation only, then evaluate held-out test."""
import argparse
import hashlib
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import sklearn
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler, FunctionTransformer
from sklearn.pipeline import Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import (average_precision_score, roc_auc_score, precision_score, recall_score,
    f1_score, fbeta_score, accuracy_score, confusion_matrix, precision_recall_curve,
    ConfusionMatrixDisplay, PrecisionRecallDisplay)
from .ingestion import load_csv
from .schema import FEATURES, NUMERIC, CATEGORICAL, features, is_missing_mask, labels, normalize


def hashes(frame):
    return pd.util.hash_pandas_object(features(frame), index=False)


def split_group(frame, groups, size, seed):
    a,b=next(GroupShuffleSplit(n_splits=1,test_size=size,random_state=seed).split(frame,groups=groups))
    return frame.iloc[a].reset_index(drop=True),frame.iloc[b].reset_index(drop=True)


def partition(frame, mode, official_test=None, seed=42):
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'synthetic' or 'unsw'")
    frame=normalize(frame)
    if mode=='synthetic':
        if 'episode' not in frame or is_missing_mask(frame['episode']).any(): raise ValueError('Synthetic records require non-empty episode IDs')
        dev,test=split_group(frame,frame.episode,.20,seed)
        train,val=split_group(dev,dev.episode,.25,seed)
    else:
        if official_test is None: raise ValueError('Official test CSV required')
        test=normalize(official_test)
        train,val=split_group(frame,hashes(frame),.20,seed)
    for part in (train,val,test):
        features(part)
        if labels(part).nunique()!=2: raise ValueError('Each split must contain both labels; use more data')
    return train,val,test


def pipeline(estimator):
    numerical=Pipeline([('log',FunctionTransformer(np.log1p)),('scale',StandardScaler())])
    prep=ColumnTransformer([('num',numerical,NUMERIC),('cat',OneHotEncoder(handle_unknown='ignore'),CATEGORICAL)])
    return Pipeline([('preprocess',prep),('classifier',estimator)])


def choose_threshold(y, score, min_precision=.60):
    p,r,t=precision_recall_curve(y,score)
    p,r=p[:-1],r[:-1]
    f2=5*p*r/np.maximum(4*p+r,1e-12)
    eligible=np.where(p>=min_precision)[0]
    met=len(eligible)>0
    if not met: eligible=np.arange(len(t))
    idx=eligible[np.argmax(f2[eligible])]
    return float(t[idx]), bool(met)


def metrics(y, score, threshold):
    pred=(score>=threshold).astype(int)
    tn,fp,fn,tp=map(int,confusion_matrix(y,pred,labels=[0,1]).ravel())
    return dict(accuracy=float(accuracy_score(y,pred)),precision=float(precision_score(y,pred,zero_division=0)),
        recall=float(recall_score(y,pred,zero_division=0)),f1=float(f1_score(y,pred,zero_division=0)),
        f2=float(fbeta_score(y,pred,beta=2,zero_division=0)),average_precision=float(average_precision_score(y,score)),
        roc_auc=float(roc_auc_score(y,score)),false_positive_rate=fp/max(1,fp+tn),tn=tn,fp=fp,fn=fn,tp=tp,
        rows=len(y),prevalence=float(np.mean(y)))


_REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LEGACY_REPORT_DIR = 'outputs/experiments/legacy'


def _validate_safe_output_dir(output_dir: str | Path, *, role: str) -> Path:
    """Prevent accidental or symlink-aliased overwrites of protected artifacts (REV-005 / REV-049)."""
    raw_str = str(output_dir)
    if '\x00' in raw_str:
        raise ValueError(f'Invalid {role} path containing NUL character')

    cand = Path(raw_str)
    # Reject symlinked path components before resolution to close symlink alias bypasses
    probe = cand if cand.is_absolute() else (Path.cwd() / cand)
    for ancestor in (probe, *probe.parents):
        try:
            if ancestor.is_symlink():
                raise ValueError(f'Refusing symlinked {role} path component ({ancestor})')
        except OSError:
            pass

    resolved = Path(__import__('os').path.realpath(probe)).resolve()
    protected_subtrees = [
        Path(__import__('os').path.realpath(_REPO_ROOT / 'reports')).resolve(),
        Path(__import__('os').path.realpath(_REPO_ROOT / 'outputs' / 'review')).resolve(),
        Path(__import__('os').path.realpath(_REPO_ROOT / 'outputs' / 'experiments' / 'synthetic')).resolve(),
        Path(__import__('os').path.realpath(_REPO_ROOT / 'outputs' / 'experiments' / 'unsw')).resolve(),
        Path(__import__('os').path.realpath(_REPO_ROOT / 'outputs' / 'experiments' / 'evaluation_protocol')).resolve(),
    ]
    for protected in protected_subtrees:
        if resolved == protected or protected in resolved.parents:
            raise ValueError(
                f'Refusing to write train.py {role} into protected directory ({resolved}); '
                f'use {DEFAULT_LEGACY_REPORT_DIR!r} or an isolated directory.'
            )
    return resolved


def train(frame, mode, test_frame=None, model_dir='models', report_dir=DEFAULT_LEGACY_REPORT_DIR, seed=42, trees=120):
    _validate_safe_output_dir(model_dir, role='model_dir')
    _validate_safe_output_dir(report_dir, role='report_dir')
    tr,va,te=partition(frame,mode,test_frame,seed)
    xtr,xva,xte=map(features,(tr,va,te)); ytr,yva,yte=map(labels,(tr,va,te))
    candidates={'logistic_regression':LogisticRegression(max_iter=1000,class_weight='balanced',random_state=seed),
                'random_forest':RandomForestClassifier(n_estimators=trees,min_samples_leaf=3,class_weight='balanced_subsample',random_state=seed,n_jobs=-1)}
    trained={}; validation={}
    for name,est in candidates.items():
        model=pipeline(est).fit(xtr,ytr); s=model.predict_proba(xva)[:,1]
        threshold,met=choose_threshold(yva,s)
        trained[name]=model
        validation[name]={**metrics(yva,s,threshold),'threshold':threshold,'precision_target_met':met}
    selected=max(validation,key=lambda n:validation[n]['average_precision'])
    model=trained[selected]; threshold=validation[selected]['threshold']; score=model.predict_proba(xte)[:,1]
    train_hash=set(hashes(tr)); val_hash=set(hashes(va)); test_hash=hashes(te)
    overlap=test_hash.isin(train_hash|val_hash).to_numpy(); novel=~overlap
    report=dict(mode=mode,seed=seed,trees=trees,sklearn_version=sklearn.__version__,features=FEATURES,
        split_rows={'train':len(tr),'validation':len(va),'test':len(te)},selected_model=selected,
        threshold=threshold,validation=validation,test=metrics(yte,score,threshold),
        overlap={'test_rows_matching_development_features':int(overlap.sum()),'train_validation_shared_feature_hashes':len(train_hash&val_hash)},
        constant_score_test_ap=float(yte.mean()))
    if yte[novel].nunique()==2: report['novel_feature_test_subset']=metrics(yte[novel],score[novel],threshold)
    category='scenario' if 'scenario' in te else 'attack_cat' if 'attack_cat' in te else None
    if category:
        breakdown=pd.DataFrame({'category':te[category].astype(str),'label':yte,'alert':(score>=threshold).astype(int)})
        report['category_alert_rates']=breakdown.groupby(['category','label']).alert.agg(['size','mean']).reset_index().to_dict('records')
    md,rd=Path(model_dir),Path(report_dir); md.mkdir(parents=True,exist_ok=True); rd.mkdir(parents=True,exist_ok=True)
    run_id=hashlib.sha256(pd.util.hash_pandas_object(pd.concat([tr,va,te],ignore_index=True),index=False).values.tobytes()+f'{mode}:{seed}:{trees}:{sklearn.__version__}'.encode()).hexdigest()[:16]
    report['run_id']=run_id
    joblib.dump({'model':model,'mode':mode,'threshold':threshold,'run_id':run_id,'name':selected,'features':FEATURES,'sklearn_version':sklearn.__version__},md/f'{mode}.joblib')
    (rd/f'{mode}_metrics.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    fig,ax=plt.subplots(figsize=(5,4)); ConfusionMatrixDisplay.from_predictions(yte,score>=threshold,display_labels=['Benign','Suspicious'],ax=ax,cmap='Blues',colorbar=False); ax.set_title(f'{mode}: held-out test'); fig.tight_layout(); fig.savefig(rd/f'{mode}_confusion.png',dpi=160); plt.close(fig)
    fig,ax=plt.subplots(figsize=(6,4)); PrecisionRecallDisplay.from_predictions(yte,score,ax=ax); ax.axhline(yte.mean(),ls='--',color='gray',label='Prevalence'); ax.legend(); ax.set_title(f'{mode}: held-out precision–recall'); fig.tight_layout(); fig.savefig(rd/f'{mode}_pr.png',dpi=160); plt.close(fig)
    audit=te.copy(); audit['score']=score; audit['prediction']=(score>=threshold).astype(int); audit['outcome']=np.select([(yte==1)&(audit.prediction==1),(yte==0)&(audit.prediction==1),(yte==1)&(audit.prediction==0)],['TP','FP','FN'],default='TN')
    # Only share synthetic row-level evidence by default.
    if mode=='synthetic': audit.groupby('outcome',group_keys=False).head(12).to_csv(rd/'synthetic_error_examples.csv',index=False)
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--mode',choices=['synthetic','unsw'],default='synthetic'); p.add_argument('--train',default='data/synthetic.csv'); p.add_argument('--test'); p.add_argument('--model-dir',default='models'); p.add_argument('--report-dir',default=DEFAULT_LEGACY_REPORT_DIR); p.add_argument('--seed',type=int,default=42); a=p.parse_args()
    if a.mode=='unsw' and not a.test: p.error('--test required for UNSW official split')
    result=train(load_csv(a.train),a.mode,load_csv(a.test) if a.test else None,a.model_dir,a.report_dir,a.seed)
    print(json.dumps({k:result[k] for k in ['mode','run_id','selected_model','threshold','test']},indent=2))

if __name__=='__main__': main()
