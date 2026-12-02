# Keygen CE 1.8.0: serialize commercial renewals and atomically remember payments.
# The authenticated product service sends a SHA-256 namespaced payment reference.
# No raw provider IDs, keys, email addresses, or tokens are stored in this ledger.
Rails.application.config.to_prepare do
  module ::PornFetchIdempotentRenewals
    def renew
      return super unless license.policy.metadata&.fetch('commercial_model', nil) == 'pornfetch-perpetual-updates-v1'

      authorize! license, to: :renew?
      reference = request.headers['Idempotency-Key'].to_s
      unless reference.match?(/\A[0-9a-f]{64}\z/)
        return render_bad_request detail: 'a stable SHA-256 payment reference is required', code: :PAYMENT_REFERENCE_REQUIRED
      end

      renewed = false
      failure = nil
      license.with_lock do
        ledger = Array(license.metadata&.fetch('pf_renewals', []))
        unless ledger.include?(reference)
          if license.suspended? || license.expiry.nil?
            failure = 'license must be activated and not suspended before renewal'
          elsif ledger.length >= 128
            # Never prune history or silently weaken deduplication.
            failure = 'renewal ledger capacity reached; operator migration required'
          else
            license.renew!
            license.update!(metadata: (license.metadata || {}).merge('pf_renewals' => ledger + [reference]))
            renewed = true
          end
        end
      end
      return render_unprocessable_entity(detail: failure) if failure

      if renewed
        BroadcastEventService.call(event: 'license.renewed', account: current_account, resource: license)
      end
      render jsonapi: license
    end
  end

  controller = Api::V1::Licenses::Actions::PermitsController
  controller.prepend(PornFetchIdempotentRenewals) unless controller < PornFetchIdempotentRenewals
end
