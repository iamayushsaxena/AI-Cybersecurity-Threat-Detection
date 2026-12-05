import pandas as pd
import pytest
from threat_detection.schema import features, FEATURES
from threat_detection.simulate import generate
from threat_detection.train import partition, train, choose_threshold
from threat_detection.detect import load_model, score_records, safe_csv


def test_reproducibility():
    pd.testing.assert_frame_equal(generate(3,5,10),generate(3,5,10))


def test_schema_excludes_labels_and_metadata():
    assert list(features(generate(3,5,10)))==FEATURES


@pytest.mark.parametrize('bad',[-1,float('inf'),None,'junk'])
def test_invalid_numeric(bad):
    df=generate(3,2,5); df['dur']=df['dur'].astype(object); df.loc[0,'dur']=bad
    with pytest.raises(ValueError): features(df)


def test_missing_column():
    with pytest.raises(ValueError): features(generate(3,2,5).drop(columns='proto'))


def test_group_split():
    a,b,c=partition(generate(42,60,25),'synthetic'); sets=[set(x.episode) for x in (a,b,c)]
    assert not (sets[0]&sets[1] or sets[0]&sets[2] or sets[1]&sets[2])


def test_threshold():
    threshold,met=choose_threshold([0,0,1,1],[.1,.2,.7,.8]); assert .2<threshold<=.7 and met


def test_csv_safety():
    assert "'=1+1" in safe_csv(pd.DataFrame({'flow_id':['=1+1']}))


def test_end_to_end(tmp_path):
    df=generate(42,60,25); report=train(df,'synthetic',model_dir=tmp_path/'models',report_dir=tmp_path/'reports',trees=15)
    model=load_model('synthetic',tmp_path/'models'); batch=generate(99,5,15).drop(columns=['label','scenario']); batch.loc[0,'proto']='unknown'
    result=score_records(batch,model); assert len(result)==len(batch); assert result.score.between(0,1).all(); assert result.model_run.eq(report['run_id']).all()
    assert result.alert_id.ne('').equals(result.prediction.eq('suspicious')); assert 'label' not in result
    assert sum(report['test'][k] for k in ('tp','tn','fp','fn'))==report['split_rows']['test']


def test_unsw_adapter_with_synthetic_fixture(tmp_path):
    a=generate(10,30,20); b=generate(11,10,20)
    report=train(a,'unsw',b,model_dir=tmp_path/'models',report_dir=tmp_path/'reports',trees=10)
    assert report['split_rows']['test']==len(b)
    assert report['overlap']['train_validation_shared_feature_hashes']==0
