package provider

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// ---- cp_environment ---------------------------------------------------------------------------------

type environmentResource struct{ c *Client }

type environmentModel struct {
	ID              types.String `tfsdk:"id"`
	ProjectID       types.String `tfsdk:"project_id"`
	Name            types.String `tfsdk:"name"`
	Tier            types.String `tfsdk:"tier"`
	FromEnvironment types.String `tfsdk:"from_environment"`
	BranchID        types.String `tfsdk:"branch_id"`
	EndpointID      types.String `tfsdk:"endpoint_id"`
	Endpoint        types.String `tfsdk:"endpoint"`
}

type environmentView struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Tier       string `json:"tier"`
	State      string `json:"state"`
	BranchID   string `json:"branch_id"`
	EndpointID string `json:"endpoint_id"`
	Endpoint   string `json:"endpoint"`
}

func NewEnvironmentResource() resource.Resource { return &environmentResource{} }

func (r *environmentResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_environment"
}

func (r *environmentResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A project environment: its own branch, endpoint, secrets and limits.",
		Attributes: map[string]schema.Attribute{
			"id":               schema.StringAttribute{Computed: true, PlanModifiers: keep()},
			"project_id":       schema.StringAttribute{Required: true, PlanModifiers: replace()},
			"name":             schema.StringAttribute{Required: true, PlanModifiers: replace()},
			"tier":             schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: keepOrReplace()},
			"from_environment": schema.StringAttribute{Optional: true, PlanModifiers: replace()},
			"branch_id":        schema.StringAttribute{Computed: true, PlanModifiers: keep()},
			"endpoint_id":      schema.StringAttribute{Computed: true, PlanModifiers: keep()},
			"endpoint":         schema.StringAttribute{Computed: true, PlanModifiers: keep()},
		},
	}
}

func (r *environmentResource) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	if req.ProviderData != nil {
		r.c = req.ProviderData.(*Client)
	}
}

func (r *environmentResource) read(ctx context.Context, m *environmentModel) error {
	var v environmentView
	if err := r.c.Do(ctx, http.MethodGet, fmt.Sprintf("/v1/projects/%s/environments/%s", m.ProjectID.ValueString(),
		m.ID.ValueString()), nil, &v); err != nil {
		return err
	}
	// An import may name the environment rather than give its ID: keep the ID the API answers with.
	m.ID, m.Name, m.Tier = types.StringValue(v.ID), types.StringValue(v.Name), types.StringValue(v.Tier)
	m.BranchID, m.EndpointID, m.Endpoint = types.StringValue(v.BranchID), types.StringValue(v.EndpointID),
		types.StringValue(v.Endpoint)
	return nil
}

func (r *environmentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan environmentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := map[string]any{"name": plan.Name.ValueString()}
	if !plan.Tier.IsUnknown() && !plan.Tier.IsNull() {
		body["tier"] = plan.Tier.ValueString()
	}
	if !plan.FromEnvironment.IsNull() {
		body["from_environment"] = plan.FromEnvironment.ValueString()
	}
	var out struct {
		Operation   Operation `json:"operation"`
		Environment struct {
			ID string `json:"id"`
		} `json:"environment"`
	}
	if err := r.c.Do(ctx, http.MethodPost, "/v1/projects/"+plan.ProjectID.ValueString()+"/environments", body, &out); err != nil {
		resp.Diagnostics.AddError("Creating environment", err.Error())
		return
	}
	if _, err := r.c.Wait(ctx, out.Operation.ID); err != nil {
		resp.Diagnostics.AddError("Creating environment", err.Error())
		return
	}
	plan.ID = types.StringValue(out.Environment.ID)
	if err := r.read(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Reading environment", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *environmentResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var st environmentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if err := r.read(ctx, &st); err != nil {
		if IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Reading environment", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &st)...)
}

// ImportState takes "<project_id>/<environment id or name>", e.g. terraform import cp_environment.dev prj_123/dev.
// from_environment is not read back: it only seeds the branch when the environment is created.
func (r *environmentResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importProjectChild(ctx, req, resp, "<project_id>/<environment id or name>")
}

func (r *environmentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan environmentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *environmentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var st environmentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	var out struct {
		Operation Operation `json:"operation"`
	}
	err := r.c.Do(ctx, http.MethodDelete, fmt.Sprintf("/v1/projects/%s/environments/%s", st.ProjectID.ValueString(),
		st.ID.ValueString()), nil, &out)
	if IsNotFound(err) {
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Deleting environment", err.Error())
		return
	}
	if _, err := r.c.Wait(ctx, out.Operation.ID); err != nil {
		resp.Diagnostics.AddError("Deleting environment", err.Error())
	}
}

// ---- data "cp_workspace" ------------------------------------------------------------------------------

type workspaceDataSource struct{ c *Client }

type workspaceModel struct {
	ID        types.String `tfsdk:"id"`
	Name      types.String `tfsdk:"name"`
	TenantID  types.String `tfsdk:"tenant_id"`
	IsDefault types.Bool   `tfsdk:"is_default"`
}

func NewWorkspaceDataSource() datasource.DataSource { return &workspaceDataSource{} }

func (d *workspaceDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workspace"
}

func (d *workspaceDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		Description: "A workspace the caller can see, by name (default: the caller's default workspace).",
		Attributes: map[string]dschema.Attribute{
			"id":         dschema.StringAttribute{Computed: true},
			"name":       dschema.StringAttribute{Optional: true, Computed: true},
			"tenant_id":  dschema.StringAttribute{Computed: true},
			"is_default": dschema.BoolAttribute{Computed: true},
		},
	}
}

func (d *workspaceDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, _ *datasource.ConfigureResponse) {
	if req.ProviderData != nil {
		d.c = req.ProviderData.(*Client)
	}
}

func (d *workspaceDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg workspaceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	var out struct {
		Items []struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			TenantID  string `json:"tenant_id"`
			IsDefault bool   `json:"is_default"`
		} `json:"items"`
	}
	if err := d.c.Do(ctx, http.MethodGet, "/v1/workspaces", nil, &out); err != nil {
		resp.Diagnostics.AddError("Listing workspaces", err.Error())
		return
	}
	for _, w := range out.Items {
		if (cfg.Name.IsNull() && w.IsDefault) || (!cfg.Name.IsNull() && w.Name == cfg.Name.ValueString()) {
			cfg.ID, cfg.Name, cfg.TenantID = types.StringValue(w.ID), types.StringValue(w.Name), types.StringValue(w.TenantID)
			cfg.IsDefault = types.BoolValue(w.IsDefault)
			resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
			return
		}
	}
	resp.Diagnostics.AddError("Workspace not found", "No workspace with that name is visible to this token.")
}
