"""Private, conditional sync of opaque measurement snapshots."""
import base64
import hashlib
import hmac
import json
import os
import re
from urllib.request import Request, urlopen
from urllib.error import HTTPError

def handler(event, context):
    headers = {'Content-Type':'application/json','Cache-Control':'no-store',
        'Access-Control-Allow-Origin':os.environ['ORIGIN'],
        'Access-Control-Allow-Headers':'Content-Type',
        'Access-Control-Allow-Methods':'POST, OPTIONS'}
    def reply(status, **kw):
        return {'statusCode':status,'headers':headers,'body':json.dumps(kw)}
    method=event.get('httpMethod')
    if method=='OPTIONS': return reply(200)
    if method!='POST': return reply(405)
    try:
        body=event.get('body') or ''
        if len(body)>140000: return reply(413)
        args=json.loads(base64.b64decode(body) if event.get('isBase64Encoded') else body)
        code=hashlib.sha256(args['key'].encode()).hexdigest()
        if not hmac.compare_digest(code,os.environ['ACCESS_SHA']): return reply(403)
        data=args.get('data')
        store={'Authorization':'Bearer '+context.token['access_token']}
        name='check' if args.get('test') is True else 'current'
        url='https://storage.yandexcloud.net/'+os.environ['BUCKET']+'/'+name+'.json'
        if data is not None:
            if not isinstance(data,str) or len(data)>95000: return reply(400)
            obj=json.loads(data)
            if obj['v']!=1 or len(base64.b64decode(obj['i'],validate=True))!=12 or len(base64.b64decode(obj['d'],validate=True))<16: return reply(400)
            revision=args['rev']
            if revision:
                if not re.fullmatch('[a-fA-F0-9-]{16,80}',revision): return reply(400)
                store['If-Match']='"'+revision+'"'
            else: store['If-None-Match']='*'
            store['Content-Type']='application/json'
        req=Request(url,headers=store,data=None if data is None else data.encode(),method='GET' if data is None else 'PUT')
    except (TypeError,KeyError,ValueError,AttributeError): return reply(400)
    try:
        with urlopen(req,timeout=6) as result:
            return reply(200,rev=result.headers['ETag'].strip('"'),data=result.read().decode() if data is None else None)
    except HTTPError as e:
        if e.code==404 and data is None and b'NoSuchKey' in e.read():return reply(200,rev='',data=None)
        if e.code in (409,412):return reply(409)
        from xml.etree import ElementTree as ET
        return reply(502,storage=e.code,reason=ET.fromstring(e.read()).findtext('Code'))
    except Exception: return reply(503)
