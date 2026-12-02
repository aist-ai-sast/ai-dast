var $wnd = $wnd || window.parent;
var $strongName = 'ABCDEF0123456789ABCDEF0123456789';
var $gwt_version = "2.9.0";
function SecretService_Proxy_getSecret(callback){
  helper = new RemoteServiceProxy$ServiceHelper(this, 'SecretService_Proxy', 'getSecret');
  try {
    streamWriter = createStreamWriter(this, 'com.example.client.SecretService', 0);
    payload = toString(streamWriter);
    invoke(helper, payload);
  } catch(ex) {
  }
}
