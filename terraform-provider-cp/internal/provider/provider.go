// Package provider implements the control plane's Terraform provider.
package provider

import (
	"context"
	"net/http"
	"os"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type cpProvider struct{ version string }

type providerModel struct {
	URL        types.String `tfsdk:"url"`
	Token      types.String `tfsdk:"token"`
	APIVersion types.String `tfsdk:"api_version"`
}

func New(version string) func() provider.Provider {
	return func() provider.Provider { return &cpProvider{version: version} }
}

func (p *cpProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "cp"
	resp.Version = p.version
}

func (p *cpProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages projects, services and environments through the control plane's management API.",
		Attributes: map[string]schema.Attribute{
			"url":         schema.StringAttribute{Optional: true, Description: "API base URL. Default: $CP_URL."},
			"token":       schema.StringAttribute{Optional: true, Sensitive: true, Description: "Management token. Default: $CP_TOKEN."},
			"api_version": schema.StringAttribute{Optional: true, Description: "Pin an API revision (CP-API-Version)."},
		},
	}
}

func (p *cpProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	c := &Client{URL: os.Getenv("CP_URL"), Token: os.Getenv("CP_TOKEN"), HTTP: &http.Client{Timeout: 60 * time.Second}}
	if !cfg.URL.IsNull() {
		c.URL = cfg.URL.ValueString()
	}
	if !cfg.Token.IsNull() {
		c.Token = cfg.Token.ValueString()
	}
	if !cfg.APIVersion.IsNull() {
		c.APIVersion = cfg.APIVersion.ValueString()
	}
	if c.URL == "" || c.Token == "" {
		resp.Diagnostics.AddError("Missing configuration", "Set url and token, or CP_URL and CP_TOKEN.")
		return
	}
	resp.ResourceData = c
	resp.DataSourceData = c
}

func (p *cpProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{NewProjectResource, NewServiceResource, NewEnvironmentResource}
}

func (p *cpProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{NewWorkspaceDataSource}
}
