# frozen_string_literal: true

require 'net/http'
require 'json'

module RedmineAuthOidc
  # Minimal JSON over HTTPS client for the identity provider
  module Http
    TIMEOUT = 10
    MAX_BODY_SIZE = 1024 * 1024
    LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'].freeze

    class << self
      # HTTPS is mandatory, except for a provider on the loopback interface
      # (development and testing).
      def secure_url?(url)
        uri = URI.parse(url.to_s)
        return false if uri.host.blank?

        uri.scheme == 'https' || (uri.scheme == 'http' && LOOPBACK_HOSTS.include?(uri.host))
      rescue URI::InvalidURIError
        false
      end

      def get_json(url, headers = {})
        request_json(Net::HTTP::Get, url, headers)
      end

      def post_form(url, form, headers = {})
        request_json(Net::HTTP::Post, url, headers) {|req| req.set_form_data(form)}
      end

      # Sends the request and returns [status, body]
      def perform(uri, request)
        Net::HTTP.start(uri.hostname, uri.port,
                        use_ssl: uri.scheme == 'https',
                        open_timeout: TIMEOUT, read_timeout: TIMEOUT, write_timeout: TIMEOUT) do |http|
          http.request(request) do |response|
            body = +''
            response.read_body do |chunk|
              body << chunk
              raise Error, "response of #{uri.host} is too large" if body.bytesize > MAX_BODY_SIZE
            end
            return response.code.to_i, body
          end
        end
      end

      private

      def request_json(klass, url, headers)
        raise Error, "insecure or invalid URL: #{url.to_s.inspect}" unless secure_url?(url)

        uri = URI.parse(url)
        request = klass.new(uri)
        request['Accept'] = 'application/json'
        headers.each {|k, v| request[k] = v}
        yield request if block_given?

        status, body = perform(uri, request)
        json = parse(body)
        if status != 200
          code = json.is_a?(Hash) ? json['error'].to_s[0, 100] : nil
          raise Error, "#{uri.host}#{uri.path} returned HTTP #{status} #{code.presence&.inspect}".strip
        end
        raise Error, "#{uri.host}#{uri.path} did not return a JSON object" unless json.is_a?(Hash)

        json
      rescue IOError, SystemCallError, SocketError, Timeout::Error, OpenSSL::SSL::SSLError,
             Net::ProtocolError => e
        raise Error, "request to #{URI.parse(url).host} failed: #{e.class.name}"
      end

      # The parser error is discarded on purpose: it quotes the body
      def parse(body)
        JSON.parse(body.to_s)
      rescue JSON::ParserError, EncodingError
        nil
      end
    end
  end
end
