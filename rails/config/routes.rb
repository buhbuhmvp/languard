Rails.application.routes.draw do
  # Define your application routes per the DSL in https://guides.rubyonrails.org/routing.html

  # Reveal health status on /up that returns 200 if the app boots with no exceptions, otherwise 500.
  # Can be used by load balancers and uptime monitors to verify that the app is live.
  get "up" => "rails/health#show", as: :rails_health_check

  # Render dynamic PWA files from app/views/pwa/* (remember to link manifest in application.html.erb)
  # get "manifest" => "rails/pwa#manifest", as: :pwa_manifest
  # get "service-worker" => "rails/pwa#service_worker", as: :pwa_service_worker

  # Defines the root path route ("/")
  root "dashboard#index"

  # Scan and enforce. All POST: blocking a device must never be reachable by a GET
  # (prefetch, a link preview, or an <img> tag could then firewall something).
  post "/scan",       to: "dashboard#scan",       as: :scan
  post "/block",      to: "dashboard#block",      as: :block
  post "/close_port", to: "dashboard#close_port", as: :close_port
  post "/unblock",    to: "dashboard#unblock",    as: :unblock
end
