package enrich

import (
	"context"
	"net/netip"
)

type GeoResult struct {
	Country     string
	CountryCode string
	City        string
	Latitude    float64
	Longitude   float64
}

type GeoProvider interface {
	Lookup(ip netip.Addr) (*GeoResult, error)
}

type noopGeoProvider struct{}

func NewNoopGeoProvider() GeoProvider {
	return &noopGeoProvider{}
}

func (n *noopGeoProvider) Lookup(ip netip.Addr) (*GeoResult, error) {
	return &GeoResult{
		Country:     "Unknown",
		CountryCode: "XX",
	}, nil
}

type GeoEnricher struct {
	provider GeoProvider
}

func NewGeoEnricher(provider GeoProvider) *GeoEnricher {
	return &GeoEnricher{provider: provider}
}

func (g *GeoEnricher) Name() string { return "geo" }

func (g *GeoEnricher) Enrich(ctx context.Context, ec *EventContext) error {
	if !ec.IP.IsValid() {
		return nil
	}

	result, err := g.provider.Lookup(ec.IP)
	if err != nil {
		return err
	}

	ec.Signals["geo_country"] = result.CountryCode
	ec.Signals["geo_city"] = result.City
	ec.Signals["geo_lat"] = result.Latitude
	ec.Signals["geo_lon"] = result.Longitude
	return nil
}
