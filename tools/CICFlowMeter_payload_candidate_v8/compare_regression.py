import csv,math
from collections import Counter
from packet_audit_support import integer,CORE_FIELDS
from verify_long import ALIASES
from check_model_features import transform,EXPECTED_PREPROCESSOR_SHA256
from context_experiment import number_equal
FROZEN_JAR_SHA = 'not_set'

def signature(row,candidate=False):
    alias=lambda n:ALIASES.get(n,n) if candidate else n
    return (integer(row['Protocol']),row[alias('Source IP')].strip(),integer(row[alias('Source Port')]),
            row[alias('Destination IP')].strip(),integer(row[alias('Destination Port')]),
            *(integer(row[alias(k)]) for k in CORE_FIELDS))


def compare(path,references,config):
    desired={};matches={};counts=Counter()
    for ref in references:
        original={f['column_name']:f['original_value'] for f in ref['fields']}
        sig=signature(original);desired[sig]=ref['original_record'];matches[ref['original_record']]=[]
    with path.open(encoding='utf-8-sig',newline='') as h:
        reader=csv.DictReader(h)
        if not reader.fieldnames or len(reader.fieldnames)!=95 or len(set(reader.fieldnames))!=95:
            raise ValueError('Expected 95 unique native-export columns')
        for row in reader:
            counts['native_csv_rows']+=1
            if None in row or None in row.values() or row['Export Metadata Version']!='payload_candidate_v8':
                raise ValueError('Malformed candidate row or wrong profile')
            try:sig=signature(row,True)
            except (ValueError,ArithmeticError):
                counts['rows_with_invalid_matching_fields']+=1;continue
            n=desired.get(sig)
            if n is not None:matches[n].append(row)
    results,summary,groups=[],Counter(),{}
    for ref in references:
        n=ref['original_record'];hits=matches[n]
        result={'original_record':n,'protocol':ref['protocol'],'duration_group':ref['duration_group'],
                'endpoints':ref['endpoints'],'matching_segments':len(hits)}
        if len(hits)!=1:
            result['status']='unmatched' if not hits else 'ambiguous'
            result['candidate_start_end_us']=[{k:r[k] for k in ('Export Flow Start Unix Us','Export Flow Last Seen Unix Us')} for r in hits[:5]]
        else:
            row=hits[0];original={f['column_name']:f['original_value'] for f in ref['fields']}
            raw_checks=[]
            for f in ref['fields']:
                name=f['column_name']
                if name in {'Flow ID','Timestamp','Label','Source IP','Destination IP'}:continue
                v=row[ALIASES.get(name,name)]
                raw_checks.append({'field':name,'original_column_position':f['column_position'],
                                   'original':f['original_value'],'candidate':v,'matches':number_equal(f['original_value'],v)})
            a,b=transform(original,config),transform(row,config,True)
            differences=[{'feature':name,'original_transformed':x,'candidate_transformed':y,'absolute_difference':abs(x-y)}
                for name,x,y in zip(config['output_features'],a,b) if not math.isclose(x,y,rel_tol=1e-6,abs_tol=1e-6)]
            result.update(status='model_features_match' if not differences else 'model_feature_mismatches',
                          feature_count=75,exactly_equal_float32_features=sum(x==y for x,y in zip(a,b)),
                          differences_beyond_tolerance=differences,maximum_absolute_difference=max(abs(x-y) for x,y in zip(a,b)),
                          numeric_mismatches=[r for r in raw_checks if not r['matches']],
                          candidate_start_epoch_us=row['Export Flow Start Unix Us'],
                          candidate_end_epoch_us=row['Export Flow Last Seen Unix Us'])
        summary[result['status']]+=1
        group=f'{ref["protocol"]}_{ref["duration_group"]}';groups.setdefault(group,Counter())[result['status']]+=1
        results.append(result)
        print(f'Record {n} (protocol {ref["protocol"]}): {result["status"]}',flush=True)
    return {'status':'payload_candidate_v8_regression_complete','candidate_jar_sha256':FROZEN_JAR_SHA,
            'reference_flows':len(references),'summary':dict(summary),'by_protocol_and_duration':{k:dict(v) for k,v in groups.items()},
            'counts':dict(counts),'records':results,'rtol':1e-6,'atol':1e-6,
            'matching_rule':'Unique exact directed endpoints, protocol, duration, forward/backward packet counts and payload-byte totals. Headers and remaining features are excluded from matching. Unmatched and ambiguous cases are not successes.',
            'limitations':['All 127 references are development regressions for V7, including the former V6 independent sample; they are not an independent V7 holdout.',
                           'Deterministic stratified engineering sample, not a statistically representative sample or ML holdout.',
                           'Only uniquely aligned flows can be compared; do not ignore unmatched or ambiguous cases.',
                           'No full capture/window parity, node aggregation, prediction, IPv6 or fragmentation validation.'],
            'preprocessor_sha256':EXPECTED_PREPROCESSOR_SHA256,'preprocessing_refitted':False,
            'separate_candidate_built':True, 'existing_exporter_modified':False, 'independent_validation':False,'model_inference_performed':False,'full_exporter_compatibility_established':False}

